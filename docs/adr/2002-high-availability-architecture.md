---
status: accepted
owner: Fraser Jarvis (@fjarvis)
---

# High Availability Architecture

**Authors:** Fraser Jarvis (@fjarvis)

> **Amendment pending: ADR-0073 (liveness-only heartbeat, proposed 2026-10-29, PR #6704).** ADR-0073
> D14 replaces the gateway's replay of the stored `RegisterRequest` through `ProxyRegister` (the WS-4
> replay path described below) with an id-only `GatewayUpstream.ProxyReattach`; the gateway then keeps
> no `RegisterRequest`. The `ProxyRegister` replay branch stays only for an agent the server has no
> registration record for. Nothing has changed in the product yet: until ADR-0073 is Accepted and
> lands, this ADR describes what ships.
**Review:** hardened after adversarial review by the `enterprise-architect` validator and
`gpt-5.6-sol` (both read the codebase), then revised again per the PR #3320 `CHANGES_REQUESTED`
review; see *Guarantees and non-guarantees*, *Deployment topology and replication axes*, and the two
*Review findings incorporated* rounds below.

> **Implementation state (2026-11-14, against dev @ 2c49b4ea0).** Partially implemented; one server
> replica is still the only supported shape. `LeaderElector` (`leader_elector.{hpp,cpp}`) is built
> and constructed at boot in `server.cpp`, and the singleton-loop gate (`leader_gate.hpp`, classes
> from `background_jobs.hpp`) is wired at five `leader_gate_permits` sites: `ca.publish_crl`,
> `policy_evaluator.dispatch_due`, `quarantine_reconciler.tick`, `command_outbox.deliver` and
> `schedule_runner.tick`. The **safe-to-scale gate is not lifted**: the per-workstream status and
> the open gate clauses are in `docs/ha-delivery-matrix.md`, which tracks what ships (this ADR
> wins on conflict about the decisions).

## Context

Yuzu today is a **single-server design**. The server tier assumes one live process:
the agent gRPC stream registry, operator/MCP sessions, the execution event bus, and the
command→execution correlation map are all **per-process in-memory** state; several control-plane
stores are still **local SQLite**; the CA root key and enrollment state sit on **local disk**; and
the background workers that dispatch commands run **unconditionally on every process** with no
cross-instance guard. The existing `docs/operations/disaster-recovery.md` and
`capacity-planning.md` describe HA as *active-passive over shared NFS with SQLite/Litestream* —
pre-Postgres and now wrong.

We need High Availability as a **general product capability**, serving both **self-managed on-prem**
(first-deployment target, possibly a single Postgres, minimal extra infrastructure) **and a future
SaaS** offering (managed Postgres, cloud primitives available) from **one architecture**. HA must not
be scoped to any single customer, and we must **not assume the customer runs HA Postgres**.

Three groundwork facts make this tractable rather than a rewrite:

1. **The Erlang gateway already clusters** (OTP `pg` process groups, ETS registry) and already
   tolerates *server* failover — it re-proxies a `ProxyRegister` for the agents a restarted or
   replaced server no longer knows, because the new server may be a fresh instance with an empty registry.
   Since #5695 that replay is evidence-driven (a targeted replay of the ids a heartbeat verdict lists as
   unknown; a full replay on enough directory-unknown ids (`BatchHeartbeatResponse.directory_unknown_session_count`, #9214) or a truncated verdict that counts at least one (both limited by a cooldown), or
   on a lost CONNECTED notice; the exact triggers are in the header block of `yuzu_gw_upstream.erl`), not an unconditional
   replay of every held agent on reconnect.
   **But** per-agent *targeted* routing is today a **node-local ETS lookup**
   (`yuzu_gw_registry:lookup`, `yuzu_gw_registry.erl:90`) — `pg` is used only for broadcast groups —
   so distributed intra-cluster agent→node routing is **net-new work**, not a free property (see §7).
2. **ADR-0031 (presentation/core/engine decomposition)** already commits the direction: sessions and
   the MCP replay ring "move behind the core boundary" so presentation can "scale horizontally."
   Note this **reverses** the *as-built* auth decision (post-Postgres migration) that put sessions
   **in-memory on a monotonic clock on purpose** (AuthDB routed concern) — §4 argues that reversal
   explicitly rather than treating ADR-0031 as unopposed.
3. **Postgres availability already bounds the whole system.** The server fails closed with *no*
   SQLite fallback (ADR-0007) — if Postgres is unreachable, no instance can serve. So Postgres is
   already the availability floor in every deployment, which means a Postgres-backed coordination
   default adds **no new single point of failure**.

## Decision

Adopt a **hybrid, on-prem-first (SaaS-capable) HA architecture**:

- The **operator/API plane** (REST, dashboard, MCP incl. streaming) runs **active–active** behind a
  load balancer.
- The **agent-connectivity plane** is concentrated on the **gateway cluster**, which is **mandatory
  in HA deployments** (direct server↔agent streams remain fully supported for single-node
  deployments). This fuses "server HA" and "multiple/regional gateways" into one mechanism — at the
  honest cost of net-new distributed intra-cluster routing and shared presence state (§7, §7a).
- **Singleton background work** runs on a **single fenced leader**; every side-effecting dispatch is
  emitted through a **transactional outbox with claim-before-side-effect and receiver-side
  idempotency**, so the guarantee is **at-least-once + idempotent receiver = effectively-once**, not
  a magic exactly-once (§6).
- All cross-instance coordination sits behind a **narrow seam with a Postgres-backed default**
  (fenced advisory-lock leader election + `LISTEN`/`NOTIFY`-as-hint over durable outbox tables with a
  reconnect cursor-poll), pluggable for SaaS without touching call sites. **Design for flexibility,
  implement one.**

### Guiding principles

- **Minimize infrastructure the customer must operate.** Prefer primitives that ride the Postgres
  they already run over standing up etcd/ZooKeeper/Consul/NATS/Redis. Where we ship a clustered
  dependency (HA Postgres), **we package and operate it inside the delivery bundle**.
- **Server-tier HA and storage HA are orthogonal axes.** Multi-instance servers can run against a
  single Postgres (Postgres an accepted SPOF) *or* against HA Postgres. Nothing in the server design
  *requires* Postgres to be HA.
- **Make it durable, resume anywhere.** Survivable state becomes durable and keyed so any instance
  can pick it up; **LB stickiness is a later locality optimization, never a correctness requirement.**
- **Promise only what the protocol guarantees.** No claim of exactly-once, location-transparency, or
  monotonicity that the mechanism does not actually deliver (see *Guarantees and non-guarantees*).

## Deployment topology and replication axes

This ADR must serve **both** the current monolithic server **and** the accepted (design-only,
binds-prospectively) presentation/core/engine decomposition of ADR-0031/0032/0033. Today all these
roles are **one binary**, so "behind the LB" trivially means the whole server; prospectively they
split and HA is defined over **independent replication axes**. Crucially, **the operator-plane load
balancer fronts _presentation_, not core** (ADR-0031: presentation "terminates HTTP, SSE and MCP" and
is "inside the bearer-credential trust boundary"; sessions/replay "move behind the core boundary"
precisely so **presentation** can scale horizontally). "Server tier" in this ADR is the collective
replicated server-role set — **presentation + core as two distinct axes** — *not* a fused
server+everything box, and *not* core alone:

- **Presentation replicas** — **terminate HTTP/SSE/MCP and front the operator-plane LB**, inside the
  bearer-credential trust boundary (ADR-0031); dashboard/HTMX render + protocol framing; **no `yuzu`
  database access of their own**; scale horizontally once sessions are durable (§4). SSE/MCP client
  streams are terminated here and **relayed from core's event spine** — presentation never reads the
  `yuzu` outbox directly (§5).
- **Core replicas** — the **API authority and sole `yuzu`-database writer**, and the owner of
  coordination (leader lock, transactional outbox, background workers; §§3/5/6). Sits **behind
  presentation**, not directly on the LB; `/readyz` gates presentation→core routing (ADR-0031: an LB
  must never be routed to a surface that can't serve while core is down). §§3–12's "operator plane"
  spans both roles — presentation terminates, core adjudicates.
- **Gateway replicas** — the per-zone gateway clusters (§7, §7a).
- **Engine replicas / jobs** — use-case engine host (UCE) instances, headless, consuming core through
  the versioned API as engine principals (ADR-1005), with their **own derived-state database** distinct
  from `yuzu`. So **`yuzu`-database availability and engine-database availability are separate axes**,
  and an engine outage must not take down core.

**Boundary rule (ADR-0031 INV-31-3, no cross-component DB access) — governs every section below.**
Only **core** touches `yuzu`: all reads/writes, `LISTEN`/`NOTIFY`, advisory locks, the event outbox,
and **session validation** are core's. **Presentation holds no `yuzu` handle** — it terminates the
client protocol, forwards credentials, and reaches durable state *exclusively through core's versioned
API*; it receives events over a **core→presentation event spine** (a resumable SSE/gRPC stream core
exposes, cursor-owned by core). The southbound **gateway gRPC** likewise terminates on **core**, on a
core service endpoint distinct from the operator-plane LB. Therefore, wherever a section below says
"every server," "any instance," or "server tier" *does* DB or coordination work, read **"every core
replica"**; presentation's role is protocol termination + relay, never direct durable-state access.

**Consequence for NVD (finding 1):** NVD/CVE sync and matching are being **strangled OUT of the server
into the UCE engine** (ADR-0023; ADR-1005 execution-plan Phase 7). Their HA is an **engine-tier**
concern (engine replicas/jobs + the engine DB + leader-among-engines for the sync job) — **not** a
server store leader-synced into `yuzu`. The earlier draft's "NVD leader-syncs to shared Postgres" is
**withdrawn** (§9). The `Server tier` glossary term spans **presentation + core** accordingly (the LB
fronts presentation; core is the API authority behind it), so it does not codify a fused
server+everything model.

## Guarantees and non-guarantees

- **Command dispatch: effectively-once.** At-least-once delivery via a transactional outbox +
  claim-before-side-effect, made effectively-once by **receiver-side idempotency** — the **agent**
  dedups on a stable `command_id` at the true endpoint. (The gateway forwards **transparently
  (unconditionally)** and does **not** itself dedup today — verified in `yuzu_gw_agent.erl`, which
  overwrites its `command_id`-keyed correlation entry; agent-side dedup alone is sufficient at the
  endpoint, so a gateway-side check is an optional future optimization, not a correctness dependency.)
  **This depends on a receiver mechanism that does not durably exist yet:** the agent's dedup is today
  two in-memory `std::unordered_set`s
  (`dedup_current_`/`dedup_previous_`, `agent.cpp:3464`) **`.clear()`d on every fresh connection**
  (`agent.cpp:2484`), so an agent reconnect or daemon restart — the most common failure mode — wipes
  it. **Durable agent-side command idempotency is therefore a named prerequisite workstream** (WS-0),
  not an existing property; until it lands the end-to-end guarantee degrades to at-least-once across an
  agent bounce. **WS-0 must also durably retain and _replay the terminal outcome_, not merely suppress
  the duplicate:** today a duplicate returns a bare `REJECTED` (`agent.cpp:2497`), which correctly
  stops re-execution but **loses the original success result** when the *first* acknowledgement was the
  thing that got lost (execute → succeed → ack dropped → re-drive → `REJECTED`, original outcome gone).
  So the durable store must return the *stored original outcome* on a duplicate — otherwise the honest
  guarantee is only **"effect-once, result-maybe-lost,"** which the ADR would then have to state. We do
  **not** promise exactly-once (a crash between claim commit and RPC send is unavoidable; durable
  receiver dedup **plus outcome-replay** is what closes it).
  *Update (2026-10-30, ADR-0074 conflict 8): under the decided asynchronous default a failover can lose a
  claim, and a reclaimed step is sent under a new command id that WS-0 dedup does not absorb; this holds
  across a failover only once ADR-0074 D13's command-outbox-and-dispatch and execute-once-claims
  requirements are met.*
- **Events/SSE: at-least-once with gap detection.** Durable monotonic event IDs; consumers replay
  from a cursor / `Last-Event-ID`; NOTIFY is a latency hint only. A consumer may see a duplicate
  event and must tolerate it.
  *Update (2026-10-30, ADR-0074 conflict 8): under the decided asynchronous default this holds across a
  failover only once ADR-0074 D13's event-outbox requirement is met.*
- **Leadership: fenced, not exclusive-by-wall-clock.** A fencing token is checked in the same
  transaction as every side-effecting claim; two momentary leaders cannot both commit the same
  occurrence.
  *Update (2026-10-30, ADR-0074 conflict 8): under the decided asynchronous default the fence holds across
  a failover only once ADR-0074 D13's leader-epoch requirement is met.*
- **Durability: selectable.** RPO=0 holds **while a synchronous-commit quorum is available**; the
  shipped default is 3-node quorum (see §11/§13). It is *not* "writes always available" — loss of
  quorum blocks writes by design (fail-closed, consistent with ADR-0007).
  *Update (2026-10-30, ADR-0074 conflict 8): the decided default becomes asynchronous replication, and
  RPO=0 for acknowledged writes is no longer a target; see the updates at the end of §11 and §13.*
- **Session expiry: absolute wall-clock, DB-clock-integrity-dependent.** Moving sessions to Postgres
  trades per-host monotonicity for a single shared wall clock; this is weaker on the monotonic axis
  and depends on DB-primary clock integrity (§4).

## Decisions by area

### 1. Availability model — hybrid (Q1)
Active–active operator plane; gateway-concentrated agent plane; fenced-leader background work.
Chosen over active-passive and over full active-active agent-stream distribution.

### 2. Agent plane — gateway-fronting mandatory in HA (Q2)
No server holds a direct agent `Subscribe` stream in an HA deployment; all agents terminate on the
gateway cluster and servers hand commands to it. Direct-connect stays supported for single-server
installs. **Honest pricing (per review):** gateway-fronting does *not* make the routing problem
disappear — it **trades cross-server stream routing for (a) a fenced agent→cluster directory in
Postgres, (b) net-new distributed intra-cluster agent→node routing inside each gateway cluster, and
(c) the pending-dispatch retry loop** (§7). That is still a favourable trade — one place agents
terminate, the existing replay/circuit-breaker path, trust-zone isolation — but the team is asked to
judge it against the active-active-streams alternative with the intra-cluster cost **priced in**, not
assumed free.

### 3. Coordination substrate — seam + Postgres default (Q3)
Narrow interfaces — a **fenced** `LeaderElector` and a cross-instance signal/event channel
(`NOTIFY`-as-hint over a durable outbox table with a **mandatory reconnect cursor-poll + periodic
safety poll**). Ship only the Postgres implementation; a SaaS backend (Redis/NATS) drops in without
touching call sites. Constraints this imposes (backend affinity, no transaction-mode pooler on
coordination connections) are in §10.

**Fencing token, made explicit (finding 3):** the advisory lock provides mutual exclusion only while
its owning connection lives — it says nothing about a *paused* former leader resuming work after the
lock silently moved. So leadership carries an explicit **monotonically-increasing epoch** (a Postgres
sequence bumped on each acquisition; the acquirer records `current_leader_epoch`; since #6535 the epoch also carries the Postgres timeline, see the Update below). Every
side-effecting claim (§6) checks `claim.epoch == current_leader_epoch` **in the same transaction as
the claim**, independent of whether the actor still *believes* it holds the lock. A stale ex-leader
therefore cannot commit a claim even in the window before it notices its lock dropped.

**Update (2026-11-01, #6535) — the epoch is timeline-packed and floored by the surviving row.** A sequence
alone is not monotonic across a *lossy* promotion: under asynchronous replication, or a degraded non-strict
quorum, the promoted standby can lack the latest mint (both the sequence advance and the `leader_state` row),
so a new leader can re-mint the sequence value a paused ex-leader still holds, and the equality fence admits
both. (Postgres WAL-logs a sequence 32 values ahead, so a promoted standby normally resumes past a lost value
and does not repeat it; the repeat needs the lost mint to be one that crossed a 32-value boundary, so the
exposure was narrow, not absent. `scripts/ha/ha-leader-epoch-lossy-promotion.sh` forces that case.) Reading
the surviving row cannot repair that on its own (the promoted node may have lost the row too), so the epoch
carries the one coordinate every promotion advances regardless of what WAL was lost:
`epoch = GREATEST((GREATEST(timeline, prev_row_epoch >> 32) << 32) + nextval(leader_epoch_seq), prev_row_epoch + 1)`.

* The timeline is the Postgres WAL-insertion timeline of the primary the elector is connected to, read inside
  the mint statement from `pg_walfile_name(pg_current_wal_lsn())` (not `pg_control_checkpoint()`, which lags
  a fast promotion). A promotion moves it from T to T+1, so the new leader's epoch is strictly greater than
  anything the old timeline issued. The epoch stays a single `bigint`, so `epoch_fence_sql()` and every fenced
  claim site are unchanged.
* `prev_row_epoch` is the `leader_state.current_leader_epoch` row for the same lock, read in the same
  statement under the advisory lock (same schema, so ADR-0012 §3 is respected). It is a **floor**, not the
  protection: the enablement store orders epochs (`issuer_epoch <= epoch`), so a logical restore, a
  `pg_upgrade` or a logical-replication cutover (the new cluster restarts at timeline 1 while the restored row
  and `issuer_epoch` keep the old, higher timeline) or a sequence older than the row (a table-only restore, or
  `ALTER SEQUENCE ... RESTART`) must never mint below the surviving row. The packed term takes
  `GREATEST(timeline, prev_row_epoch >> 32)` so the **sequence stays live** while a restored row pins a higher
  timeline than the real one: with the floor alone every mint there would be exactly `prev + 1`, and a lossy
  promotion that loses the latest mint would re-mint the very epoch a paused ex-leader holds. A row of
  `INT64_MAX` makes the mint fail loudly (`bigint out of range`), never wrap; repair is to delete the row (or
  `UPDATE` it to a value no higher than the epoch you want next), then run the `issuer_epoch` reset from
  `docs/user-manual/upgrading.md`. The floor assumes the lock holder is the only writer
  of the row: a manual `UPDATE` racing a mint can still be overwritten, as before #6535.
* Refusals enforced rather than assumed: the sequence is capped at `MAXVALUE 4294967295` (migration v2; at
  the cap `nextval` raises, and `ALTER SEQUENCE ... RESTART` is a safe remedy because of the floor: the first mint after it is monotonic but lands one timeline above the real one with a count of 0, so it pins the timeline as in item 3 until the real timeline catches up; the elector warns, and reaching the cap takes 2^32 elections), and a
  timeline outside `1..2^31-1` is refused before `nextval`; both land in the existing `epoch_record` acquire
  failure, fail closed. At boot (and on every reconnect) the elector probes the timeline and **refuses to
  open** if it cannot read it (a DSN that resolves to a standby already fails earlier, in the migration
  step; a Postgres platform without the WAL functions fails here); the leader-only passes stay paused and the
  failure is counted as `acquire_failures{cause="connect"}`, the log line being the attribution.

**What this covers:** a lossy promotion of a streaming standby, and a restore / `pg_upgrade` / cutover in
which the `leader_state` row survives. **What this does not cover** (the canonical list, stated so it is not
read as "the epoch is monotonic across any promotion"; every other document defers to it):

1. two live primaries (the fence is per database, §3 above is unchanged on that);
2. a restore or cutover that loses the `leader_state` row but keeps `plugin_config_store.enablement_meta.
   issuer_epoch` (the elector must not read another store's schema): enablement batches are rejected as fenced
   until `issuer_epoch` is reset (`docs/user-manual/upgrading.md`);
3. a lossy promotion while the surviving row pins a HIGHER timeline than the real one (a restored cluster):
   the timeline cannot separate epochs there, so only the sequence does, which is the pre-#6535 protection (a
   repeat needs the lost mint to have crossed a 32-value boundary). A sequence that is BEHIND the row's low
   32 bits (a logical-replication cutover or a table-only restore does not carry it) would make every mint
   exactly the row plus one, so the elector advances the sequence to the minted count part at the first such
   (floored) mint, best-effort and never lowering it below its current value (clamped one below the cap so the repair cannot park the sequence there; a runtime role without `SELECT` and `UPDATE` on the sequence cannot run it,
   and then every election stays at the stored epoch plus one). The first election, and the election after it
   (`setval` resets Postgres' sequence pre-logging, so that one always crosses a pre-log boundary), remain
   exposed, as does any election whose `setval` record a lossy promotion also loses; the elector logs a
   warning at every acquisition until the real timeline reaches the pinned one (the promotion that reaches
   it is itself still unprotected);
4. same-timeline loss: a crash recovery that loses an unflushed mint (`synchronous_commit=off`, `fsync=off`)
   keeps the timeline;
5. a physical-snapshot restore started without archive recovery, which keeps its timeline while the sequence
   and the row roll back together;
6. consecutive lossy promotions under orchestration that lets a node promote without having seen the previous
   promotion's timeline history, and a PITR with a pinned `recovery_target_timeline` that reuses a timeline
   (Patroni's candidate check is believed to refuse the former; **unverified, verify before relying on it**);
7. a rolling upgrade while a pre-#6535 binary can still lead, and a downgrade: an older binary mints small
   epochs, which are different (so the equality fence still works) but not larger (so the enablement ordering
   rejects its batches until `issuer_epoch` is reset).

Out of scope here and tracked as follow-ups: other sequence-backed ordering fences share the lossy-promotion
class and are unchanged (`gateway_route_store`'s `connection_epoch`, and `policy_store`'s
`remediation_claim_seq` claim ids). The enablement-store wedge described in item 2 is latent today because
nothing in the server calls `EnablementStore::set_desired_batch`; re-derive its severity in whichever change
first adds a production caller.

Epochs are now `>= 2^32`. The evidence is the `[leader-elector]` Catch2 cases (deterministic SQL-level
simulation of the loss) and **one** manual scenario of the WS-9 script on a 3-node Patroni async rig (passed on 2026-11-01 against the final, row-floored mint, and earlier against the timeline-only form); no workflow runs it. This update does **not** lift the safe-to-scale gate. **Decided (2026-11-01):** the project lead accepted the residuals above for this change. They are tracked as #6845 (Patroni stale-timeline promotion and consecutive lossy promotions), #6846 (database restore), #6847 (`issuer_epoch` after a downgrade), #6848 (managed-Postgres probe), #6849 (tests for the timeline source and the probe refusal), #6851 (sibling sequence fences) and #6852 (observability and test follow-ups).

### 4. Operator sessions — durable in Postgres, absolute wall-clock (Q4)
Sessions move from the in-memory map (`AuthManager::sessions_`, `steady_clock`) to durable Postgres
rows **core validates**, executing the ADR-0031 direction. Presentation terminates the request and
**forwards the credential**; **core owns** validation, the short-TTL cache, the generation token, and
live revalidation (ADR-0031: presentation is inside the bearer-credential trust boundary but is not a
`yuzu` reader) — any core replica can validate any session. **This ADR explicitly reverses the
as-built in-memory-monotonic decision** (chosen for NTP-step resistance of `expires_at` /
`elevated_until` / MFA step-up, `auth_types.hpp`). The trade, stated honestly (correcting an earlier draft's
false "better by construction" claim):
- Postgres `now()` is **transaction-start wall-clock, not monotonic**. A backward clock step on the
  DB primary would *un-expire* sessions and *extend* live JIT-elevation and MFA step-up windows.
- `now()` **does** fix cross-*host* skew (the reason the in-memory map can't simply be shared), but
  **regresses** the monotonic property on the DB host.
- Mitigations required by this decision: (a) treat DB-primary clock integrity as a security
  dependency (monitor for backward movement; alert); (b) the **security-sensitive short windows**
  (JIT elevation, MFA step-up) are stored as absolute timestamps **and** additionally bounded by an
  issue-time + max-delta check evaluated server-side, so a backward DB step cannot silently lengthen
  an elevation beyond its authored maximum. Threat model is weaker than the endpoint case (the DB
  host is trusted operator infrastructure), which is why this is acceptable — but it is a reversal
  with a real regression, not a free win. A short-TTL cache + generation token (the `rbac_store`
  pattern) keeps sessions off the hot path. LB stickiness is a later locality optimization.

  **Invariant docs superseded by this decision (finding 4)** — accepting §4 contradicts two
  routed-concern rows as written, which must be updated in the same change: the **AuthDB row**
  ("Sessions are in-memory-only — no durable session surface on this store") and the **clock-guarded
  retention** row's carve-out ("NOT the `auth_db` session sweep — sessions moved out of AuthDB with
  the Postgres migration and live in-memory on a MONOTONIC clock, immune to this hazard by
  construction"). Once sessions are durable Postgres rows on a wall clock, the session sweep is **no
  longer exempt** from the clock-guard rule and must adopt the guarded shape. Listed under
  *Consequences*.

### 5. Event / SSE fan-out — durable outbox + NOTIFY-as-hint (Q5)
`ExecutionEventBus` becomes a **local** fan-out fed by a **dedicated append-only Postgres event
outbox** with **durable monotonic event IDs** (replacing the per-process channel counters,
`execution_event_bus.cpp:62`). Invariants (per review):
- **Atomic outbox write:** the source-state mutation and the event-row insert commit in **one
  transaction**; `NOTIFY` fires after commit. A crash therefore never leaves state without its event
  or vice versa.
- **Delivery:** every **core** replica `LISTEN`s and, **on every (re)connect to the promoted primary,
  polls the outbox forward from its last-seen cursor**, plus a periodic safety poll — NOTIFYs issued
  around a failover are lost and must not be relied on. Core re-publishes onto the **core→presentation
  event spine**; presentation-terminated SSE/MCP consumers replay via `Last-Event-ID` / `?since=`
  against **core's spine API** (never the `yuzu` outbox directly) and **tolerate duplicates**
  (at-least-once). Cursor ownership: the client cursor is core's; presentation is a stateless relay.
- The outbox inherits the **clock-guarded retention** rules (routed concern). Its rows are also the schedule runner's spent-ticket ledger (#6096, `approval_id`), so any reaper must retain approval-bearing rows at least 7 days from creation.
- *Update (2026-10-30, ADR-0074 conflict 8):* under the decided asynchronous default, a failover can
  lose outbox rows and let the promoted primary issue transaction ids below a replica's last-seen
  cursor, so polling forward from it can skip events; ADR-0074 D13's event-outbox requirement must be
  met before this delivery invariant holds across a failover.

**Load-bearing prerequisite:** cross-instance correlation requires execution state in Postgres.
`execution_tracker` (SQLite) and `cmd_execution_ids_` (in-process map, `agent_service_impl.hpp:330`)
migrate to Postgres, and their counter updates (`agents_responded` / `agents_success`) MUST be
**atomic SQL** (`SET x = x+1` / `RETURNING`), never app-side read-modify-write — the hazard class
CLAUDE.md already flags for `sqlite3_changes()` (concurrent responses now land on multiple
instances).

**Status (WS-1(1b)): SATISFIED.** `execution_tracker` migrated to Postgres via ADR-0065
(fresh-start, no SQLite backfill); its `agents_responded`/`agents_success`/`agents_failure` counters
are recomputed in-transaction from `agent_exec_status` via correlated `COUNT(*)` inside
`UPDATE ... RETURNING`, never app-side read-modify-write. `cmd_execution_ids_` moved to
`ExecutionTracker`'s PG-backed `command_execution` table (`record_command_dispatch`/
`lookup_command_record`), closing the cross-replica hazard this prerequisite names — see
`docs/executions-history-ladder.md`.

**Update (2026-10-24, #4990).** The table's entry points were renamed from `record_command_execution`/
`lookup_execution_id` (and `AgentServiceImpl::record_execution_id`/`resolve_execution_id`) to
`record_command_dispatch`/`lookup_command_record` (and `record_command_dispatch`/
`resolve_response_provenance`), because the table now holds one row per DISPATCH carrying the
dispatched `plugin` as well as the (possibly empty) execution id: a stored response's plugin label is
the server's own record, and a response with no record is labelled `~unverified`. The per-pass reap cap
was re-decided to 50,000 for the new inflow. The decision recorded above (a PG-backed correlation
shared across replicas) is unchanged.

**Update (2026-11-28, #3844 first slice): what the live delivery poll does today.** It differs from the
target above and the target stands. The live bus `id` is still a per-channel counter, not the durable
`event_id`. Cross-replica delivery is a ~2s poll over a Postgres commit-settle horizon
(`w_xid < pg_snapshot_xmin(...)`); there is no `LISTEN`. A bare `event_id` resume is **not** safe: a
lower id can commit after a higher one. The poll also publishes some of a process's own events from a
transaction whose COMMIT was reported failed (remembered in memory only): the **completion** event, without
run counts, and a device's own final result while it still stands and the run is unfinished. When `xmin`
goes below the cursor (a lossy promotion or restore) the cursor moves down to it and the poll does not go
back for earlier rows. After a change of database history (a restore into a new server, #9106; logically
copied rows; polls moving between two histories) rows at or above the cursor can still be delivered again
or late. Not covered: that transaction's other events, more than 1024 outstanding such transactions,
other processes' rows below the moved cursor or under reused ids that `xmin` has already passed (left to
the durable replay), a restart (remembered transactions are lost), a failover to a standby that lost
transactions (#9106), rows that settled before the first pass when the boot cursor read failed, events past
the 24 h retention, and loss-free reconnect to a different replica. Detail: `docs/executions-history-ladder.md`.

### 6. Background workers — fenced leader + transactional outbox (Q6)
A single **core** instance holds the **fenced** leader lock and runs the singleton loops. The correctness
model, corrected per review — a claim alone does **not** give exactly-once, because a crash between
claim-commit and the external send is unavoidable:
- **Claim-before-side-effect is the invariant** (as `DeploymentEngine` already does,
  `deployment_engine.cpp:125` — claim `staged→executing`, *then* dispatch). Any refactor that
  dispatches before the occurrence-CAS re-opens double-fire and is prohibited.
- **Transactional outbox:** a side-effecting dispatch commits a `pending` outbound-command row (with a
  **stable occurrence/command ID**) in the same transaction as the state transition; a claimed
  delivery loop drives `pending → sent`. A crash re-drives from `pending`.
  - **Documented exception — the stable-occurrence-key producer (WS-3 3.3, `CommandOutboxStore`).**
    A producer whose state transition lives in a *different* store than the outbox cannot literally
    share one transaction with the enqueue. `CommandOutboxStore` therefore ships **two** enqueue APIs:
    `claim_and_enqueue_on(conn, …)` for a future producer whose state IS in Postgres and CAN share the
    txn (the literal contract above), and the autocommitting `claim_and_enqueue(…)` for a producer
    whose transition is a separate write. The **first and only wired producer, `ScheduleRunner`**, uses
    the latter: its transition (`ScheduleEngine::advance_schedule`) is a separate write, committed
    *after* the enqueue. This is a **deliberate, reviewed substitute for same-txn atomicity, not a
    violation of the guarantee**: the `occurrence_id` is a deterministic PRIMARY KEY, so a crash between
    the enqueue commit and the advance re-derives the identical key and reads `AlreadyEnqueued` on the
    re-fire — no lost fire (enqueue commits *before* advance, and advance runs only on enqueue success)
    and no double fire. The one non-atomic consequence — a second producer-side execution row + a
    duplicate `queued` audit on the re-fire — is suppressed at the producer (the re-fire cancels its
    duplicate execution row and does not re-audit). Restoring literal same-txn atomicity via
    `claim_and_enqueue_on` is tracked (#4165) as a cleanliness improvement, not a correctness fix.
- **Receiver idempotency:** the **agent** dedups on `command_id` at the true endpoint (the gateway
  forwards transparently, no gateway-side dedup today), so an at-least-once re-drive is effectively-once
  — **contingent on WS-0** making the agent's dedup durable (today's `dedup_current_`/`dedup_previous_`
  are in-memory and cleared on reconnect, `agent.cpp` `dedup_current_.clear()`).
  - **Redelivery horizon (#3678).** The agent's dedup is a ring over the most recent
    `kAgentDedupRingRows` TERMINAL commands, so a stable `command_id` re-sent after that many newer
    commands is a fresh claim and RE-EXECUTES. The outbox therefore bounds a redrive by a COUNT, not a
    clock. Before a row's first attempt it records the shared `dispatch_seq` (advanced once per recorded
    dispatch call at the one dispatch chokepoint), this process's count of dispatches whose record write
    failed, and the leader epoch (`ExecutionTracker::current_dispatch_position`). A redrive's estimate is the
    shared delta plus the unrecorded delta — differenced when the same leadership term reads it, the reader's
    whole local count when another term does — and one that reaches `kMaxOutboxRedeliveryHorizonCommands` is
    dead-lettered `redelivery_horizon_exceeded`; a shared sequence that went backwards is dead-lettered
    `redelivery_sequence_regressed`. Neither is sent. The constant is `static_assert`ed to at most half the ring
    (`common/include/yuzu/command_replay_horizon.hpp`). It is an estimate, not a proof: it over-counts
    (fleet-wide, per-target fan-out, `__guard__`, redrives re-recording their own id, a different-term reader's
    whole unrecorded count that never decays inside a process — safe, an early dead-letter) and can under-count
    when record writes fail on a replica other than the reading one OR in an earlier process lifetime of the same
    replica (a restart or a leadership change forgets the previous process's post-stamp failures; a restart cannot
    make the shared sequence regress, so it is not a safe refusal), when a command is dispatched before the stamp
    but reaches the agent after it, when a restore leaves the shared sequence above a row's stamp, or when a stale
    replica sends a row a peer has just dead-lettered (the send precedes the fenced write) — all unsafe; the 2x
    margin is not sized for a sustained uncounted outage, and the sound close is agent-side. An unreadable or unwired position HOLDS
    the row and ends the tick (the direction that cannot re-execute). A stamp written by an attempt that
    provably reached no agent is cleared. Not covered: a stuck row on a quiet fleet is not capped by count (the
    age and attempts caps remain #4167); `DeploymentEngine`'s fresh-`command_id` re-dispatch takes a new ring
    slot each time and is not a replay; `forward_gateway_pending` re-sends the same `command_id` a bounded
    number of times, each attempt with its own 300 s deadline.
- **Fencing token in the claim transaction:** every claim CAS checks the leader's fencing token, so a
  stale ex-leader cannot commit a claim even before it notices its lock dropped. A boolean "I am
  leader" cached outside the lock connection is prohibited.
- **`PolicyEvaluator` remediation is redesigned** (WS-3 3.4 LANDED): it now claims each target durably
  before dispatching the fix via `PolicyStore::claim_remediation` (a durable per-(policy,agent) CAS
  guarding `remediation_claim_at`, migration v2), dispatches only to the claimed subset, and releases
  the claim at FixWait maturation or when an undelivered target's stranded-fixing sweep window expires.
  The mechanism is a plain guarded-column CAS on an ordinary pooled connection, NOT the leader epoch
  fence — the operator-synchronous remediation path runs on any replica and must never be leader-gated.
  Both code-level findings (6a) are addressed: (i) `dispatch_instruction` now threads `sent_count`
  through so "all targets offline" is a real signal; (ii) failed delivery does not burn a retry
  attempt — a claimed-but-undelivered target (offline / quarantined / plugin-absent) releases the
  claim without consuming the attempt, so retry logic stays correct under HA. Behavioral change
  operators may notice: a `remediate()` for a target that has exhausted its fix-retry cap is now
  refused at claim time (HTTP 409, message: "remediation already in flight or retry cap reached for
  this policy") rather than dispatching a wasted extra fix.
- Already-correct guards (Deployment CAS, retention/rotation advisory locks) stay as
  defense-in-depth; idempotent/read-only loops run leader-only with no claim.

**Status (WS-3): 3.1 done (#4011); 3.2 done (#4134); 3.3 done (#4169); 3.4 LANDED.** `leader_elector.{hpp,cpp}`
exists (the fenced-lock primitive) and is wired in `ServerImpl` for the leader-election loop (3.2).
The transactional command outbox (3.3) has merged; `PolicyEvaluator` remediation redesign (3.4)
has landed with the durable per-(policy,agent) claim. **WS-11 (#4014) leader observability shipped:** each
replica exports `yuzu_server_leader_*` (leader belief, the epoch it leads at, acquisitions, acquire
failures and losses by closed cause, and the age of the last answered coordination query) and the
`yuzu-ha-leader` alert group ships (split brain, no leader, flapping, stale coordination). The series are
published at scrape time from a lock-free snapshot, so a stalled coordination probe cannot stall a scrape
and the age keeps growing if the election loop wedges. `SplitBrain` is verified by Prometheus rule unit
cases only (a real two-leader state cannot be built against one database), and a paused ex-leader is not
caught by it — that case is the epoch fence's alone (a frozen process serves no `/metrics`, so no alert on its own series can evaluate;
`YuzuLeaderNoLeader` fires if no other replica takes over), and `YuzuLeaderCoordinationStale` is the signal for a
leader that is alive and serving `/metrics` but whose coordination connection stopped answering. The fence is per database: replicas pointed at different databases (a split DSN, a Patroni double-primary) each pass their own fence, and that is the case `SplitBrain` can actually observe. This does not lift the safe-to-scale gate; remediation-claim
lifecycle counters (#6526), a CRL freshness gauge (#6527, since shipped) and a durable cluster-capability admission gate
(#6528) are separate items, unshipped unless noted.

### 7. Gateway cluster topology + routing (Q7)
**Independent gateway clusters, one per trust zone / region** (internal-vs-external is a trust
boundary; Erlang distribution's shared-cookie mesh must not span a DMZ or WAN). Zone/region is the
cluster unit; intra-zone scale is more nodes.

- **Fenced agent→cluster routing directory in Postgres.** The record is
  `(agent_id, cluster_id, gateway_node, connection_epoch, session_id, lease_until)`, written on
  `ProxyRegister` with **conditional (CAS) register/deregister** keyed on `connection_epoch` — a
  delayed replay from an *older* connection **cannot overwrite** a newer re-home (the bug an
  unconditional self-healing write would create). A lease that expires without renewal marks the
  route stale. The row holds no plugin-name state: a replica that holds no session for an agent
  addresses it by the plugin name in the command. (The `legacy_echo_wire_name` column added by
  `gateway_route_store` schema v6 for the Echo rename is no longer written or read; it stays as an
  unused additive column.)
- **Net-new intra-cluster routing (corrected claim).** Today `yuzu_gw_router:send_command` resolves an
  agent via node-local ETS (`yuzu_gw_registry.erl:90`) and returns `not_connected` on a miss — a
  targeted command landing on the wrong node of the right cluster fails even though a sibling holds
  the stream. **`pg` provides broadcast groups, not per-agent location transparency.** So each cluster
  needs a distributed agent→node lookup (a per-agent `pg` group, a global registry, or fan-and-filter)
  — explicit net-new work in workstream 4, **not** an existing property.
- **Southbound (gateway→core):** each cluster's upstream targets **core** on a dedicated **core
  service endpoint (its own VIP or node list), distinct from the operator-plane LB** — the gateway
  gRPC surface is core's (B7), not presentation's and not the operator LB's. Generalizes the existing
  single-upstream + circuit-breaker + `ProxyRegister`-replay path from one address to the core tier.
- **Northbound (server→gateway):** the minting server reads the directory and dials the owning
  cluster; an undeliverable command (cluster unreachable, stale/expired lease, agent mid-migration)
  stays `pending` in the outbox (§6) and is re-driven — with receiver dedup absorbing any double
  delivery during a re-home race. **Scoped by §7e (#4672):** this design note describes the
  LEADER-DRIVEN background plane's `route_unreadable` reschedule (§6/WS-3 3.3). The
  `forward_gateway_pending` detached-thread forwarding path specifically does NOT enqueue into that
  outbox — see §7e for why and what it does instead (immediate terminal resolution, never a durably
  re-driven `pending` row).
- **`gateway_node` convergence is a first-class requirement (finding 6b).** Today an agent's
  proxied-vs-direct routing hinges on `gateway_node` being populated by a **single `NotifyStreamStatus`
  gRPC call** succeeding (`GatewayUpstreamServiceImpl::NotifyStreamStatus`, which calls
  `registry_.set_gateway_node`, `gateway_service_impl.cpp:637`/`:660`); if that notification is lost, dispatch
  falls through to a **direct-stream branch that never reaches the proxied agent**. With
  gateway-fronting mandatory, WS-4 must make this **converge, not depend on one delivery** — a periodic
  reconcile that re-derives the fenced directory after a **gateway restart, a core restart, and a
  dropped registration notification**, not only the re-home race.
- **Agent-side:** agents are **pinned to their zone's cluster** (no cross-zone failover). Within a
  cluster they connect through a **cluster-front (VIP / DNS-multi / node list)** and reconnect on node
  loss. Both gateway endpoints are addressable by **VIP or node list — support both**.
  *Update (2026-10-30, ADR-0074 D9 and D10; decided by Nathan Dornbrook on 2026-10-30): "no cross-zone
  failover" now holds for fixed machines (servers, desktops) only. A roaming device (a laptop) is given
  both the internal and the internet-facing gateways of its own tenant, and prefers an internal one
  whenever one is reachable; it never fails over to another tenant's gateways. A gateway carries only
  agents of its own tenant and zone (both zones for a roaming device), and the server refuses a route
  claim outside that. The cluster unit gains the tenant: one cluster per zone and region inside one
  tenant's domain, and regions coordinate through the servers and Postgres. An agent is no longer
  pinned to one cluster (section 7h): it may use any cluster of its own tenant and zone, or of both
  zones of its tenant for a roaming device. Who classifies a device as roaming is open for ADR-0074's
  wave 4.*

**Update (2026-11-02, WS-13 / #291 — decided after a Fable plan review).**
- **First design: a VIP or a multi-address DNS name, with no agent code.** The agent takes one
  `--server` address and builds one channel (`agents/core/src/agent.cpp`, the single `CreateCustomChannel`
  call), which keeps one gateway node per session. At the gRPC layer (1.76 per the author, a one-off
  check with no retained record, the agent's channel settings, two test servers behind one multi-address name) the default `pick_first` policy moved to the surviving
  address within about a second of the connected one dying. This is **not yet measured** with a real agent,
  real TLS or a silent partition (keepalive 60 s + 20 s), so it supports "support both" in design but is
  not evidence for the gate. An agent-side endpoint list (a gRPC target built from `--server a:p,b:p` plus a
  fixed TLS target name) is built only if a static node list without DNS becomes a required topology; a
  server-advertised endpoint list is WS-15 scope.
- **Requirements this puts on the topology.** Every node's certificate must carry the name or address the
  agent dials (the agent has no target-name override). Gateway-fronted quarantine needs addresses that do
  not change: the quarantine allow-list is resolved **once at startup, deliberately** (#3429), so after the
  addresses behind the name change a quarantined agent can reach no node and cannot be released remotely.
  The resolver does not parse a list or a scheme, so any list syntax must carry a test that the
  allow-list is not empty.
- **Reconnect timing (13.1, done; implements #5990).** After a lost stream each retry waits a random whole number of
  seconds in [1, 3 x the previous delay], at most 300 s (decorrelated jitter, owner decision 2026-10-17), and the previous
  delay returns to 1 s after a successful Register. The first retry is 1 to 3 s, so the agents of a failed node return
  in three one-second buckets at first, not without bursts, and spread wider with each retry (a 10,000-agent
  simulation in `tests/unit/test_reconnect_backoff.cpp` bounds the share in any one second per round). **Cost, simulated
  and pinned by a test (attempt counts and the settled mean delay):** in a sustained outage an agent retries about twice as often as the old fixed ladder did (about
  28 attempts in 30 minutes against 13; a steady-state mean delay of about 135 s against 256 s), because a typical
  agent's delay grows far more slowly than the mean does. The enrolled-but-no-certificate retry restarts from the base at
  its first retry, then keeps growing its delay across its Register calls, with each of its waits at least 8 s so that
  the four waits outlast the server's 30 s one-certificate-per-agent window (the old fixed 2+4+8+16 s ladder summed
  to exactly 30 s). The average return after an outage is usually sooner, but the slowest 1% of agents can wait
  longer than under the old ladder (simulated for outages of 30 to 600 s: p99 about 285 s against 250 s). A restarted agent has no wait, and the heartbeat-driven re-registration cooldown (#1894) is
  unchanged. Update (2026-12-16, #10067): a gateway
  that refuses a Register for load can ask for a longer wait (trailer `x-yuzu-retry-after-ms`), which the agent takes
  when it is longer than its own delay, within the same 300 s.
- **Known gap (precondition confirmed on one rig, consequence unmeasured).** A gateway node that is up but has lost its server still acknowledges proxied
  heartbeats from node-local state (`yuzu_gw_agent_service:heartbeat/2`; an unknown session gets `NOT_FOUND`),
  and the agent re-registers only on `NOT_FOUND` or `UNAUTHENTICATED`, so the agent sees success, gets no
  trigger, its keepalives stay healthy, and the route lease (90 s) expires. The 13.0 spike confirmed the precondition on its rig (finding 4) and did not measure the consequence on two
  replicas; if it proves harmful, a WS-13 slice (the gateway ends agent streams after an outage longer than the lease) closes it.
- **Rollout.** Moving a direct-connect fleet behind a gateway silently stops its agents updating
  themselves while #5619 is open (the gateway implements neither `CheckForUpdate` nor `DownloadUpdate`),
  so the 13.4 rollout runbook must refuse unless the operator declares out-of-band package management
  (no rollout tool exists yet). It also needs
  agents of 0.15.0 or later (older agents wedge in their reconnect path, #2182), no quarantined devices,
  and a statement of what changes (client-address attribution, mTLS at the edge).
- **Gate wording.** The clause "for gateway-fronted fleets, WS-13 is done" became: WS-13's failover items for
  a deployment with more than one gateway node, and its rollout item for any fleet that still connects
  directly. Losing a server replica does not move agents (the gateway re-registers the agents a restarted or
  replaced server no longer knows, on evidence since #5695: see Context and §7g); agent failover answers
  losing a gateway node. By deployment shape: a fleet that still connects directly is newly gated (the rollout
  item); a deployment with several gateway nodes keeps the failover items.
- **Decided 2026-11-04 (#6920, the project lead).** The 13.0 spike record (`docs/ha-spikes/ws13-0-gateway-failover.md`) was input. Its figures are single-host and caveated; the follow-up measurements are tracked in #7051.
  (1) **Slice 13.6** (a gateway node that is up but has lost its server) stays OUTSIDE the gate, because its harm is untested. In the six spike runs that cut a node off from the server while leaving its agents connected (faults F3 and F3x), `/readyz` never changed and the agents stayed on the node (every route went non-routable after about 60 to 90 s); in the five with a gateway log the breaker never opened in 400 s, on a quiet single-host fleet; and dispatch kept working on the single-replica server. What happens on two replicas, where the route directory is used, is not measured: by code reading, agents may be undispatchable there, protective actions included (whether a quarantine issued in that state reaches the endpoint is unmeasured). Spike finding 10 (a command accepted and then lost after a fault on the agent port only) is unexplained and is not reproduced by the 13.6 probe; its repeat is in #7051. Slice 13.6 moves INTO the gate if the two-replica probe owned by #7082 finds an agent still attached to such a node undispatchable, or if the one-replica loaded-fleet run in #7051 finds one (that run cannot show a lease-driven failure, because one replica does not consult the route directory, so such a finding is recorded as a separate defect and the project lead decides whether 13.6 moves in). The #7082 probe is a read-only dispatch sent through any replica, including one that does not hold the agent's session, at +120 s, +300 s and +420 s after the fault, in a two-replica WS-9 or lab run (never in production enablement); "delivered" means a terminal response produced by the agent (a result or an agent-reported failure) within a deadline the harness states, and a failure synthesised by the server (for example `gateway_unavailable`) is not delivered; the same probe is run before the fault as a control, and a failed control makes the run inconclusive, not a pass; results are recorded per replica; and a pass is evidence for that rig only and does not remove the known gap. #7082 records the outcome either way. Moving 13.6 in edits every hand-stated copy of the gate together: the matrix gate sentence, decision note, WS-13 row, gate column, Phase B and stamp; the ADR decision and gate-wording bullets; the `/ha` skill section 1b, both "Remaining gate items" lines, the WS-13 row and Phase B; and roadmap 14.2.
  (2) **#5649 and #5648 are INSIDE the gate**, whatever the gateway count. ADR-2002 section 7c's convergence claim holds for one replica only until #5649 is decided and run on two replicas (section 7g), and by code reading a hung or failing server out of two can feed the gateway's only circuit breaker (on a channel with two endpoints a cleanly dead one drops out of the channel's pick, though its lost connection may still count as a failure). Done means: for #5649, the decision (sticky to one upstream endpoint, or safe on any replica) is recorded in this ADR, a WS-9 two-replica scenario is run repeatedly, with the number of runs recorded, and converges (the scenario exists since 2026-12-08 as the `converge` and `settletime` subcommands of `scripts/ha/ha-gateway-two-replica-probe.sh`; see Update 2026-12-10), with `increase(yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}[10m]) == 0` AND `increase(yuzu_server_gateway_route_desync_total{op="batch_heartbeat",outcome="replay_no_delivery_path"}[10m]) == 0` on every replica from a settle time after both are up (the second signal, #5649: a session a replica holds with no delivery path is listed for replay but is not counted as `unknown_session`, so the first alone can read zero while placement is missing), in consecutive runs (the count and the settle time are set when the scenario is written), and the one-connection guidance in `docs/user-manual/gateway.md` and the boot warning are rewritten to match the decision; for #5648, the breaker is per upstream endpoint with failover and `/readyz` stays ready while one endpoint is usable, and a rig run with one hung (not killed) server out of two, while the fleet registers and syncs so that `yuzu_gw_upstream_rpc_errors_total` rises for an `rpc_name` other than `batch_heartbeat` with a transport, timeout or server-fault code (not an encode error, a stream-limit refusal or a request-fault status), leaves the other endpoint's breaker closed (read from its `yuzu_gw_upstream_circuit_transitions_total` and `/readyz`; a heartbeat-only run proves nothing, because heartbeat flushes do not feed the breaker). #5648's per-endpoint breaker is built in PR #10090 (the `breaker` scenario of `scripts/ha/ha-gateway-two-replica-probe.sh` passed 3 of 3 on one 20-agent lab rig under changed pass conditions, recorded in `docs/ha-spikes/ws13-6-two-replica-probe.md`), and whether that satisfies this item has not been decided by the project lead (the clause above was written before it: a hung server feeds only its own endpoint's breaker now, and a layer-4 VIP is still one endpoint with one breaker; the gateway's own idle probe, an empty `BatchHeartbeat`, does feed a breaker, so count only errors of another `rpc_name`); #5649's decision is recorded in section 7g (Update 2026-12-02, not yet ratified) and a lab run exists (Update 2026-12-10) but whether it satisfies this item has not been decided by the project lead, so the gate is not lifted.
  (3) A **one-gateway** deployment is deliberately not gated on WS-13's failover items: there is no second node to fail over to. The gateway is then a single point of failure for its fleet. This gate applies only when enabling a second server replica and does not address that, and this is not a statement that one gateway is acceptable for HA. Only (2) gates it, plus the rollout item while it still has direct-connect agents. The gate is checked per deployment: a fleet with no gateway first needs the rollout item and then the row for the shape it becomes; one gateway needs #5648 and #5649; several gateways need #5648, #5649, the failover items and slice 13.7; and a second server replica stays unsupported until the row for its shape holds and every other gate clause is closed. This keeps the 2026-11-02 relaxation of the original "for gateway-fronted fleets" clause.
  (4) **Slice 13.7 (#7062)**, for a deployment with more than one gateway node, is INSIDE the gate: the server's `--gateway-command-addr` names one node, and killing it left the fleet undispatchable although every agent had re-attached. It is inside by this decision, not on measured evidence: four spike runs (H7) used the single-node address, two of them kill runs with valid probes, and none of the six probes in those two was delivered (spike finding 5: four refused as gateway-unavailable, two accepted with no result); there was no control run when it was made; a later control designed to change only the address (#7051, `docs/ha-spikes/ws13-0-h7-control.md`: one host, 3 runs in each of two arms, the probes of a run share an agent) saw probes delivered to agents on surviving gateways with the address behind a VIP; that is consistent with the premise of this decision (the single address decides delivery) and does not validate the VIP as a supported shape, and the decision rests on its stated reasoning, not on this control. By code reading, a protective command (quarantine included) sent in that state is queued as sent and then, about six seconds later for a refused connection (up to about two minutes for a silent node), recorded as `gateway_unavailable` on its execution row only; it is not confirmed delivered (the outcome is recorded as undetermined), and a missed scheduled occurrence is not retried. A release sent in that state is equally unconfirmed. On the device page only "Confirmed on device at the last status read" is evidence that a quarantine applied. The signal is `yuzu_server_gateway_forward_total{status="unavailable"}` rising; `YuzuGatewayForwardUnavailable` (added with this slice's alert, 2026-11-30) fires on it. The effect on the endpoint is unmeasured.
  Risk acceptance (the project lead, 2026-11-04; recorded on #6920, https://github.com/DevNullLtd/Yuzu/issues/6920#issuecomment-6636272238). Accepted for now: (a) slice 13.6 stays outside the gate while its harm is unmeasured, including whether a quarantine reaches an agent in that state; (b) a one-gateway deployment is a single point of failure for its fleet, which this gate does not address. Not decided: spike finding 10 (its repeat in #7051 is its review trigger). Known open defect on the supported shape, not accepted and not mitigated: behind a dead `--gateway-command-addr` node a quarantine is not delivered (slice 13.7, #7062). Not accepted: lifting the gate. One server replica is the only supported shape (`docs/user-manual/server-admin.md`, "Leader election: metrics and alerts"), and nothing in the product prevents a second replica until the cluster-capability admission gate (#6528) is built. On that supported shape with several gateways, a dead `--gateway-command-addr` node left the fleet undispatchable in the two spike kill runs (control owed, #7051; fix tracked in #7062). Owner: the project lead. Review at the first recorded outcome of #7082 or of the #7051 dispatch probe, or when every other gate clause is closed, whichever is first.
  The gate is **not lifted**.

**Status (WS-4): 4.1 done; 4.2a (writer-path hardening) done; 4.2b (Tasks A–D: store layer, per-site
fail-closed posture + renew correlation, dispatch-wiring, `route_unreadable` consumer + alert rule) done;
`#4324` per-home stream-generation fence done; 4.3a (intra-cluster routing) done; `#4555` (gateway
multi-node cluster formation) done; 4.4 (`gateway_node` convergence + `#4246` #6 session writeback,
§7c) done; rest of 4.3 (cross-cluster gateway fan-out, §7d) done.** The remaining WS-4 gate item is
WS-5 (durable cross-replica session lookup / shared presence). The fenced agent→cluster routing
directory exists (`GatewayRouteStore`,
`gateway_route_store.{hpp,cpp}`, Postgres schema `gateway_route_store`) and is written on the
gateway-upstream connect/disconnect/heartbeat paths. **The directory is no longer literally INERT** —
Task C wired `GatewayRouteStore::lookup_routes` into confined dispatch as a FALLBACK-ONLY consult
(`dispatch_route_fallback.hpp`'s `GatewayRouteFallback`): one batched read per arm walk, fired only for
candidates the local `AgentRegistry` has no live session for, and every send still passes the existing
`authz::in_scope` confinement intersection before it goes out — the reader only supplies a `cluster_id`
for an already-confined send, never bypasses it. **This changes ZERO monolith routing outcomes**: a
direct-connected agent never gets a `GatewayRouteStore` row (only the gateway-service writer path
writes rows), so on today's single-replica monolith a local miss means the agent is genuinely absent and
the fallback consult only ever CONFIRMS "no route." Proven in Task C's own test suite ([dispatch] 2163
assertions unchanged-green plus a decoy-directory-row test where a locally-known agent ignores a
deliberately-wrong directory row). A routable local-miss queues via the new
`AgentRegistry::send_via_directory` onto `gw_pending_`, carrying an optional `cluster_id` that is INERT
until 4.3 (one `gw_mgmt_stub_` today, so multi-cluster fanout does not exist yet). The epoch in "delayed
replay from an older connection cannot overwrite a newer re-home" is a **server-internal** monotonic
counter minted at `ProxyRegister` (never on the wire) that orders a fresh registration against the
existing row via a guarded upsert; concretely, the delayed-replay scenario this closes is the gateway's
circuit-recovery ProxyRegister REPLAY, which now carries the agent's existing `x-yuzu-session-id`
outgoing metadata so the server re-announces (reuses the session) rather than minting a new one. Every
post-register write (`announce_connected`/`deregister`/`renew_leases`) is instead guarded by
**`session_id` equality** — the epoch settles who WINS a fresh registration race, `session_id` settles
who may touch the row afterward. The wire gained only `StreamStatusNotification.cluster_id`. Posture was
fail-open on every runtime write failure through 4.2a; slice **4.2a** hardened the writer path itself
(tombstone semantics, a stale-route reaper, a fresh-epoch-clobber fix, guard-rejection visibility) but
deliberately deferred the fail-closed flip to **4.2b**. **4.2b Task B landed that flip as a PER-SITE
contract, not a uniform one**: `register_fresh` (the row-CREATING write) is fail-closed, the other five
writes stay fail-open (see the design-obligations bullets below for the full rationale). **4.2b Task D**
consumed the degraded-read case Task C defined (`ConfinedDispatchOutcome::route_unreadable`): the
command-outbox delivery loop now RESCHEDULES on it (a new
`yuzu_server_command_outbox_deliver_retry_cause_total{cause}` counter separates the two causes), and it
is discriminated at all FOUR operator-facing zero-reach cascade sites that can actually reach it
(#3424/#3511: `mcp_server.cpp`/`command_routes.cpp`/`workflow_routes.cpp`/`dashboard_routes.cpp`) —
`server.cpp`'s legacy-forward site is Broadcast-only and correctly carries no `route_unreadable` branch
(`ArmDispatchResult::route_unreadable` can never be set on that path) — plus two
additional `ConfinedDispatchOutcome` consumers a grep of every `containment_unreadable` site caught
(`deployment_engine.cpp`, `policy_evaluator.cpp`). **`route_unreadable` is deliberately NOT
interchangeable with `containment_unreadable`** (Gate-8 finding UP-1): a fail-closed containment gate
withholds every id BEFORE its send, forcing `sent == 0`, whereas a degraded directory read leaves the
dispatch arm walk running — so a locally-connected device is genuinely sent while a directory-only
device lands in `not_sent`. The command outbox can therefore reschedule the whole occurrence safely (it
re-drives the STABLE `command_id`, so a re-send is absorbed by WS-0 receiver dedup and the terminal
outcome replayed), but the two store consumers must NOT treat it all-or-nothing: `deployment_engine`
lets a `route_unreadable` device revert INDIVIDUALLY via `not_sent` (a whole-batch revert would send an
already-executing installer back a step and re-dispatch it next tick under a FRESH `command_id` that
dedup cannot absorb — a double-execution), and `policy_evaluator` reports genuinely-delivered devices as
delivered rather than whole-batch-undelivered. `YuzuGatewayRouteWriteFailed` (#4246 #1's alert-rule half)
and `YuzuGatewayRouteUnreadable` (the closest available signal for #4246 #8's alert-rule half) both ship
with this slice in `docs/prometheus/yuzu-alerts.yml`'s `yuzu-gateway` group — see the design-obligations
bullets below. **What remains OUT of scope for 4.2b**: multi-cluster gateway fanout (4.3, today one
`gw_mgmt_stub_`), the durable cross-replica session lookup (#4246 #3, re-homed to WS-5) — the reader
stays FALLBACK-ONLY and behaviorally inert until that lands and makes a local miss actually mean
something on a multi-replica deployment — and `gateway_node` convergence reconcile (4.4). The #4324
per-home stream-generation fence (re-scoped from #4246 #4) is now CLOSED and MERGED to `origin/dev`
(PR #4492, `c37306113`, 2026-09-17 — see the #4324 status paragraph below); 4.2b's review RE-VERIFIED the once-per-session property this section
already established before landing the reader (see the design-obligations bullet on #4 above and the
4.2b status paragraph below for the re-verification citation), and #4324's own slice re-verified it a
second time before making the fence live (`governance.d/ha-ws4-4324-stream-fence-reverification.md`).

**4.2 design obligations surfaced by the 4.1 governance review (load-bearing now that 4.2b Task C made
the directory dispatch-authoritative, fallback-only; the "cannot overwrite a newer re-home" guarantee
above is precise only for *overwrite*, and only intra-replica with a live session). Tracked as `#4246`;
**slice 4.2a closed items #2, #5, #7, #8's counter half, and #9**, **4.2b Task B closed #10 and
partially closed #1**, **4.2b Task D shipped the #1 and (partial, via `route_unreadable`) #8
alert-rule halves** (#4 RE-SCOPED, not closed — see its bullet):**
- **Epoch orders by server PROCESSING time, not connection recency** (#4246 #2 — **CLOSED, 4.2a**). The
  `nextval` is minted when a ProxyRegister is *handled*. A zombie/delayed replay whose original session
  has already left the in-memory `gateway_sessions_` map (post-DISCONNECTED, a replica restart, or a
  cross-replica fan-out) previously fell into the FRESH branch, minted a *higher* epoch, and WON the
  CAS. **4.2a closes this**: `ProxyRegister`'s mechanism (c) branch — a presented session unknown to
  this replica's `gateway_sessions_` — now renews the PRESENTED session in the directory instead of
  calling `register_fresh`, so it never mints a fresh epoch or reaches the clobbering branch. The
  session-id-minting/`gateway_sessions_`-population half of the gap (the S′-vs-S response desync) is
  unchanged — see the next-but-one bullet.
- **The re-announce REUSES the session id, so a late DISCONNECTED for that same id could tombstone the
  live re-homed route** (#4246 #4 — **RE-SCOPED to #4324, CLOSED end-to-end as of that slice** (pending
  merge on `feat/ha-ws4-4324-stream-fence`, tasks `46f1e72b6`/`4b248b504`/`feabccea7`) — see the #4324
  status paragraph below for the closing mechanism; the historical analysis that follows records why the
  gap was unreachable under the shipped gateway protocol at the time it was re-scoped, not the current
  state). The MECHANISM is real and confirmed: `deregister`
  (`gateway_route_store.cpp`) predicates its tombstone only on `agent_id AND session_id` with no
  per-home discriminator; the re-announce reuses the session id; and the in-memory teardown
  (`gateway_service_impl.cpp` `clear_stream_if_session`/`remove_agent_if_session`/`gateway_sessions_.erase`)
  is likewise session-keyed. What 4.2a's TOMBSTONE actually closed is the OPPOSITE direction — item #5,
  the late-`CONNECTED` resurrection: `deregister` now nulls `session_id`/`lease_until`/`cluster_id`/
  `gateway_node` (retaining `connection_epoch`) instead of deleting, so a late CONNECTED for a now-gone
  session no-ops against the tombstone (see the `announce_connected` fallback-INSERT bullet below). It
  does NOT fence a same-session late-`DISCONNECTED` against a newer re-home, because the SQL has no
  per-home generation. **This direction has no producer under the shipped gateway** and so is
  unreachable today: `CONNECTED(S)` is emitted at most ONCE per session (`yuzu_gw_agent.erl:129`, in a
  single-shot process; the `connecting(cast,{stream_ready,_})` re-attach clause at `:143` has no
  PRODUCTION sender (only the gen_statem unit test casts it) and in any case emits no `CONNECTED`; every
  stream loss runs `do_cleanup` → the one `DISCONNECTED` at `:331` and stops). At-most-once is
  *guaranteed*, not incidental: admission funnels through `yuzu_gw_registry:take_pending/1`, which uses
  `ets:take/2` — a single ATOMIC retrieve-and-delete — so of N concurrent `Subscribe`s presenting the
  same session id exactly one consumes the pending registration and spawns an agent (the others get
  `undefined`); a per-`Subscribe` process races here on a `public` ETS table with no other serialization,
  and this atomicity is the whole guarantee (a non-atomic lookup-then-delete previously let two win — PR
  #4299 round 6). Pinned by the concurrent-barrier test in `yuzu_gw_registry_tests.erl` (exactly one
  winner across many barrier-released rounds; verified RED on the old lookup+delete). A
  normal agent reconnect uses `proxy_register/1` → plain `do_rpc` with NO `x-yuzu-session-id`
  (`yuzu_gw_upstream.erl:174-181`), so it takes the server's FRESH branch and is minted a new session
  `S'` (a late `DISCONNECTED(S)` then misses the `S'` row — `session_mismatch`, expected); only the
  circuit-recovery REPLAY (`do_rpc_replay`, `:547-550`) re-announces `S` — and BOTH replay branches
  (presented-session-known AND the presented-but-unknown "mechanism (c)", a replica restart) re-announce
  via `renew_leases`, never `register_fresh`, emitting NO `CONNECTED`. `renew_leases` is session-guarded
  (`WHERE session_id = ANY(...)`), so it can neither resurrect a tombstone (whose `session_id` is NULL)
  nor clobber a newer session's row; in either arrival order the route is correctly torn down — a
  delivered `DISCONNECTED(S)` tombstones it, and a `DISCONNECTED(S)` that `yuzu_gw_upstream` drops
  (circuit-open, or the `MAX_NOTIFY_INFLIGHT` inflight cap) leaves it to lease-expiry + the stale-lease
  reaper — and nothing resurrects a newer placement because none exists under a reused `S`. So there is
  AT MOST ONE `CONNECTED(S)` and one `DISCONNECTED(S)` per session **from the ORIGINAL wording** (an
  untrappable process/node kill or a dropped notification only shrinks that count); the only reorder is
  item #5, which IS closed. **Retired by 4.4 (`#4246` #6), narrowly, not reopened:** a replay-ADOPTED
  `ProxyRegister` (the server's `register_agent` unconditionally installs a brand-new `AgentSession`,
  wiping `gateway_node`/`wire_capabilities`/`stream_home_id` even on an adopt (as built in 4.4; #5649 later made a replay of a held live session a no-op) — see 4.4's status
  paragraph below) is followed by the gateway's OWN still-live `yuzu_gw_agent` process re-sending its
  OWN, ALREADY-STAMPED `CONNECTED(S, home)` — the SAME `home` that session's process minted at its own
  `init/1`, never a new one, and only when that process still holds session `S` (a superseded/dead
  process ignores the cast). This is a second `CONNECTED` for a session that already sent one, but it is
  **same-session, same-home** — the tripwire this invariant protects against is `CONNECTED(S, home2)`
  for a DIFFERENT home, which the fence (`stream_home_id`-stamped, exact-match on tombstone) still
  refuses exactly as before. The invariant to hold, precisely: **`session_id` ≡ exactly one gateway
  stream placement, converged via zero or more same-home `CONNECTED(S, home)`s, never a
  `CONNECTED(S, home2)`.** The per-home generation fence
  (a token stamped on both `CONNECTED`/`DISCONNECTED` — a `NotifyStreamStatus` protocol change, spanning
  the legacy in-memory teardown path too, NOT a store-only change) is deferred to the first slice that
  introduces a same-session re-CONNECT (4.3 intra-cluster re-home / 4.4 convergence / #6 replay-response
  writeback). **4.2b's review RE-VERIFIED this once-per-session property before landing Task C's
  dispatch wiring** (`governance.d/ha-ws4-42b-4324-reverification.md`): the single `CONNECTED` emit site
  is unchanged (`yuzu_gw_agent.erl:129`, a single-shot process), admission still funnels through
  `yuzu_gw_registry:take_pending/1`'s atomic `ets:take/2` (unchanged by the merged 4.2a, PR #4299), and
  the concurrent-barrier test in `yuzu_gw_registry_tests.erl` (exactly one winner across many
  barrier-released rounds) is still present and green. Tracked in #4324 (re-scoped from #4246 item #4) —
  4.2b landed only the re-verification; **the per-home fence itself is CLOSED as of #4324's own slice,
  MERGED to `origin/dev`** (PR #4492, `c37306113`, 2026-09-17; see the #4324 status paragraph below):
  `StreamStatusNotification.stream_home_id`
  (field 8, opaque per-connection-instance id minted once per `yuzu_gw_agent` process, task 1,
  `46f1e72b6`), `GatewayRouteStore`'s asymmetric tombstone predicate on the new nullable
  `stream_home_id` column (task 2, `4b248b504`, migration v3), and `gateway_service_impl.cpp`'s
  `NotifyStreamStatus` DISCONNECTED branch resolving an identical fence against `AgentRegistry`'s
  in-memory `gateway_stream_home_id` once, before the registry-clear/store-deregister/session-map-erase
  effects run (task 3, `feabccea7`). #4324's own review re-verified the once-per-session property a
  second time before landing this wiring (`governance.d/ha-ws4-4324-stream-fence-reverification.md`).
  Deliberately NOT closed by #4324: a stale `DISCONNECTED(home1)` landing BEFORE the matching live
  `CONNECTED(home2)` (two independent RPCs, no ordering guarantee) still tombstones the row, and
  `announce_connected`'s `ON CONFLICT DO NOTHING` fallback cannot re-arm a tombstoned row — left for 4.3
  (see `gateway_route_store.hpp`'s file-header FORWARD NOTE). The `duplicate_connected` positive
  tripwire on `yuzu_server_gateway_route_desync_total{op="notify_stream_status"}` that #4324's own issue
  checklist deferred is tracked separately as `#4464`.
- **The re-announce/"known-session" check is PER-REPLICA in-memory** (`gateway_sessions_`) on the
  `ProxyRegister` replay branch (#4246 #3). *Update 2026-10-11: the `BatchHeartbeat` /
  `ProxyInventory` / `NotifyStreamStatus` session resolution is now directory-authoritative — see §7f
  (merged as PR #5694, 2026-10-12); the `ProxyRegister` known-session
  check itself is unchanged.* Under active-active a replay routed to a non-owning replica still takes
  the fresh branch; closing that is the #5649 decision (§7g item 3), a gate clause since 2026-11-04 (#6920).
- **Re-announce refreshes LIVENESS (lease), not PLACEMENT** — `cluster_id`/`gateway_node` are not
  re-read on the replay branch, and a fresh re-register COALESCE-preserves the OLD cluster/node until a
  CONNECTED `announce_connected` lands; a 4.2 reader must not trust placement from a replay/fail-open
  window. Unaffected by 4.2a.
- **A stale-lease reaper is required** before 4.2 (#4246 #7 — **CLOSED, 4.2a**) — a missed DISCONNECT
  leaves an orphan lease (growth is PK-bounded, so not a capacity risk, but a dead route reads live).
  **4.2a closes this**: `GatewayRouteStore::reap_stale_routes()`, a clock-guarded background pass
  (`docs/clock-guarded-retention.md`'s adoption register has the full record) on a ~5-minute cadence,
  sweeps (a) leases expired past a 180s grace window (2× the 90s TTL) — tombstoned, not deleted — and
  (b) NULL-lease rows (tombstones, or a `register_fresh` that never got an `announce_connected`) past a
  300s purge age — hard-deleted.
- **`announce_connected`'s fallback INSERT can RESURRECT a row after `deregister`** when CONNECTED and
  DISCONNECTED race (#4246 #5 — **CLOSED, 4.2a**) — the gateway spawns one sender process per
  notification, no arrival-order guarantee: a late CONNECTED for a just-deregistered session used to
  re-insert `(epoch 0, session S, fresh lease)` for a dead stream. **4.2a closes this** via the same
  `deregister` tombstone change above: the fallback INSERT is `ON CONFLICT (agent_id) DO NOTHING`, and
  against an EXISTING tombstoned row it now no-ops instead of reviving a dead route.
- **The gateway discards the replay `ProxyRegister` response, so a server-minted fresh session desyncs
  silently** (#4246 #6 — **CLOSED, 4.4**). Pre-4.4: when the presented session was unknown (core restart
  / replica failover / post-DISCONNECT eviction) the server minted a NEW session S' and returned it, but
  the gateway's replay path ignored the response and kept stamping the OLD session id S on every
  notify/heartbeat → `renew`/`announce`/`deregister` all missed, the route stayed stale and
  wrong-sessioned until the agent reconnected. **4.4's fix is server-side, not gateway-side writeback of
  S'**: the design review (below) found that adopting a server-minted S' on the gateway would violate
  `gateway_route_store.hpp`'s FORWARD NOTE and, separately, could never actually work — the AGENT's own
  heartbeats are stamped with the AGENT's session id, which the gateway forwards verbatim and cannot
  rewrite, so a gateway-side S' adoption would leave heartbeats permanently mismatched regardless.
  Instead, `GatewayUpstreamServiceImpl::ProxyRegister` now decides ADOPT-vs-REFUSE *before* installing
  anything: whenever `GatewayRouteStore` is configured, the STORE governs the decision, never the
  in-memory `gateway_sessions_` map on its own — a presented session S is ADOPTED (the response always
  carries S, never a fresh mint) if `GatewayRouteStore::renew_leases` finds a live row still owned by
  S, or the NEW `GatewayRouteStore::reclaim_tombstoned_session` guarded CAS re-arms a TOMBSTONED (or
  entirely absent) row under S (`connection_epoch` is `0` on a brand-new row, or left UNTOUCHED on a
  re-armed existing tombstone — either way strictly no higher than anything `register_fresh`'s
  `nextval` sequence can mint, so a genuine later fresh connection still always wins). A REVIEW FIX
  (round 2, F1) removed an earlier "adopt if `gateway_sessions_` already knows it" short-circuit that
  bypassed this store check entirely — see the round-2 review note below for why that was a real,
  reachable bug, not a theoretical one. If neither store check holds — the row is LIVE under a
  DIFFERENT session — the RPC is REFUSED outright (`FAILED_PRECONDITION`, nothing installed), and the
  gateway (`yuzu_gw_upstream.erl`)
  treats that as an authoritative answer (feeds its circuit breaker a SUCCESS, not a failure) and calls
  `yuzu_gw_agent:disconnect/1` to force the AGENT-driven reconnect that is the only sanctioned recovery.
  On an ADOPT, the gateway's replay handler tells the still-live `yuzu_gw_agent` process
  (`yuzu_gw_agent:reannounce/2`) to re-send its own CONNECTED — converging `gateway_node`/
  `wire_capabilities`/`stream_home_id` (wiped by `register_agent`'s unconditional fresh-`AgentSession`
  install, a pre-existing, previously-unfixed bug this design review surfaced — see the 4.4 status
  paragraph) via the ordinary, already-tested `NotifyStreamStatus` → `set_gateway_route` path, rather
  than a new server-side carry-over mechanism. This is the SAME-SESSION-SAME-HOME `CONNECTED` exception
  to the "at most one `CONNECTED(S)`" wording above.
- **Guard-rejection no-ops are unobserved** (#4246 #8 — **counter half CLOSED, 4.2a; alert-rule half
  PARTIALLY CLOSED, 4.2b**). The 4.1 fail-open counter covers only Postgres WRITE FAILURES; a systemic
  guard-rejection desync (e.g. every `renew` matching 0 rows, every `announce` no-opping) moved neither
  a log nor a metric. **4.2a closes the counter half**: `yuzu_server_gateway_route_desync_total{op,
  outcome}` (`op` ∈ `renew_leases`\|`announce_connected`\|`deregister`\|`notify_stream_status`,
  `outcome` ∈ `shortfall`\|`session_mismatch`\|`unknown_session`) — see
  `docs/observability-conventions.md` and `docs/user-manual/metrics.md`. **4.2b ships
  `YuzuGatewayRouteUnreadable`** (`docs/prometheus/yuzu-alerts.yml`, `yuzu-gateway` group), keyed on
  `yuzu_server_command_outbox_deliver_retry_cause_total{cause="route_unreadable"}` (Task D) — the
  closest available signal, since a *degraded directory read* during dispatch is the operationally
  actionable half of "desync." This is deliberately NOT a direct alert on
  `yuzu_server_gateway_route_desync_total`'s guard-rejection outcomes: that counter is expected at a
  low background rate (a post-restart/failover baseline rise, a redelivered `DISCONNECTED`) and a
  threshold that doesn't page on those needs real fleet data first — same reasoning as the #913
  OTA-bounds alert-threshold lesson. The desync counter itself still has no dedicated alert.
- **Correlate `agent_id` on `renew_leases`** (#4246 #10 — **CLOSED, 4.2b Task B**) — renew used to match
  `session_id` alone (defense-in-depth gap against a compromised gateway renewing a foreign session).
  `renew_leases` now takes PARALLEL `agent_ids`/`session_ids` arrays and its SQL correlates on BOTH
  columns (`r.agent_id = t.agent_id AND r.session_id = t.session_id`, a `unnest()` join) — a renew
  presenting the right session but the wrong agent_id now matches zero rows. All three call sites
  (ProxyRegister's two renew branches, BatchHeartbeat) thread the resolved `agent_id` through — the
  DURABLE `(agent_id, session_id)` binding already stored in the directory is the trust anchor, so a
  correlation is deliberately checked against it rather than trusting any caller-supplied value; the
  wire's `HeartbeatRequest` carries no `agent_id` at all (only `session_id`), so `BatchHeartbeat`
  resolved it, when this slice landed, from the per-replica in-memory `gateway_sessions_` map. A
  heartbeat for a session the answering replica did not know was excluded from the renew batch
  (surfaced via `yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}`,
  new in this slice, rather than silently dropped). *Superseded 2026-10-11 (§7f): resolution is now a
  batched durable-directory read, so a non-owning replica renews the lease; `unknown_session` counts
  directory-unknown ids only.* Reached after a server-only restart (observed on one
  rig; superseded, see the 2026-10-04 update in this section and "What happens when the server restarts" in `docs/user-manual/gateway.md`).
- **Ship the write-failure fail-closed posture + alert rule** (#4246 #1 — **CLOSED, 4.2b**). The flip
  landed as a **per-site contract, not a uniform flip**: `record_route_store_failure`'s six call sites
  keep DIFFERENT postures by design — `register_fresh` (ProxyRegister's fresh-registration branch), the
  ONE row-CREATING write, is fail-CLOSED (returns `UNAVAILABLE`, mirroring the existing #3401
  `register_agent` precedent); the other five (`announce_connected`, both ProxyRegister `renew_leases`
  branches, BatchHeartbeat's `renew_leases`, `deregister`) stay fail-OPEN — see
  `record_route_store_failure`'s header comment (gateway_service_impl.cpp) for the per-site rationale.
  The metrics-doc entries for both counter families exist (`docs/observability-conventions.md`,
  `docs/user-manual/metrics.md`). **The alert rule shipped in 4.2b**: `YuzuGatewayRouteWriteFailed`
  (`docs/prometheus/yuzu-alerts.yml`, `yuzu-gateway` group), a rate-based alert on
  `yuzu_server_gateway_route_write_failed_total{op,reason}` — conservative/INITIAL thresholds, per the
  #913 OTA-bounds lesson that alert thresholds are the top source of external-review findings, to be
  tuned against real fleet data once it exists.

**Status (4.2a, 2026-09-11): writer-path hardening DONE** — `deregister` tombstone semantics,
`reap_stale_routes` (scheduled `ReplicaSafe` in `background_jobs.hpp`, WS-10 classification), the
mechanism-(c) unknown-presented-session fix, the `yuzu_server_gateway_route_desync_total` counter, and
the hot-path/reaper write-timeout split (500ms/2000ms) (#4246 #9 — **CLOSED, 4.2a**) all landed in that
slice.

**Status (4.2b, 2026-09-14): store-layer, writer-path posture, dispatch-wiring, and the
`route_unreadable` consumer all DONE (Tasks A–D).** Task A made `announce_connected` the sole writer of
placement (`register_fresh` NULLs `cluster_id`/`gateway_node` on a winning re-register) and added the
batched `lookup_routes` read. Task B landed the per-site fail-closed contract above (#4246 #1, later
fully closed by Task D's alert rule) and the `agent_id` renew correlation (#4246 #10, CLOSED). **Task C
wired the reader into confined dispatch, FALLBACK-ONLY** — local `AgentRegistry` first, the directory
consulted only on a local-registry miss, agent→cluster granularity — which **changes ZERO monolith
routing outcomes** because a direct-connected agent never has a directory row; confinement
(`authz::in_scope`) is checked before every send regardless of where the routing information came from.
**Task D consumed the resulting `route_unreadable` outcome** (a degraded directory READ, the systemic
sibling of `containment_unreadable`): the outbox delivery loop RESCHEDULES on it instead of marking
`no_agents_reached`, it is discriminated at the FOUR operator-facing zero-reach cascade sites
(#3424/#3511: `mcp_server.cpp`/`command_routes.cpp`/`workflow_routes.cpp`/`dashboard_routes.cpp`;
`server.cpp`'s legacy-forward is Broadcast-only, wires no route fallback, and correctly has no branch)
plus the `deployment_engine.cpp`/`policy_evaluator.cpp` consumers, and the `YuzuGatewayRouteWriteFailed` /
`YuzuGatewayRouteUnreadable` alert rules shipped (`docs/prometheus/yuzu-alerts.yml`). 4.2b's review also
RE-VERIFIED the once-per-session property (#4324) before this wiring landed — see the design-obligations
bullet above. **The directory is no longer literally inert, but it is still BEHAVIORALLY inert on the
monolith** — the fallback path only ever fires for a candidate genuinely absent from the local registry,
and no such candidate today has a directory row to find, so there is no observable routing-outcome
change to validate (see the WS-9 note on `docs/ha-delivery-matrix.md`'s WS-4 row: a failover scenario
for this reader has nothing to exercise until it becomes behaviorally live). Remaining WS-4 sub-work: 4.3
(net-new distributed intra-cluster agent→node routing, multi-cluster fanout — today one
`gw_mgmt_stub_`; 4.3 also owns the pre-CONNECT-race ordering gap #4324 deliberately left open, see its
status paragraph below), and the durable cross-replica session lookup (#4246 #3, re-homed to WS-5 — this
is also what makes the reader behaviorally live, since only then can a directory row outlive the writing
replica's own in-memory registry). The #4324 per-home stream-generation fence and 4.4 (`gateway_node`
convergence reconcile + the `#4246` #6 replay-session writeback) are both now CLOSED — see below.

**4.3a update (2026-09-18): the intra-cluster half of 4.3 is DONE** — per-agent `pg`-group agent→node
lookup within one Erlang gateway cluster (`yuzu_gw_registry.erl`'s `lookup/1`/`lookup_remote/1`), the
`fanout_terminal` cross-node-routing fix (`yuzu_gw_agent.erl`), and `remote_dispatched` telemetry
(`yuzu_gw_router.erl`) — component-complete-and-INERT pending `#4555` (gateway multi-node cluster
formation, entirely unimplemented in production). The pre-CONNECT-race ordering gap is **NOT**
"deliberately left open" as this paragraph previously stated — it is RESOLVED as unreachable BY
INVARIANT (see the #4324 status paragraph's PR-review-fix note below for the full resolution).
Remaining WS-4 work (as of `#4555`, 2026-09-18) was the REST of 4.3 (cross-cluster gateway fan-out —
today one `gw_mgmt_stub_` — **and** `#4555` cluster formation itself, not fan-out logic alone) and 4.4.
`#4555` merged 2026-09-19; 4.4 is now CLOSED too — see its own status paragraph below. Remaining WS-4
gate items: the REST of 4.3 (cross-cluster fan-out) and WS-5's durable cross-replica session lookup.

**Status (#4324, MERGED to `origin/dev` — PR #4492, `c37306113`, 2026-09-17T22:05:58Z): the per-home
stream-generation fence is CLOSED end-to-end**, three tasks: task 1 (`46f1e72b6`) adds
`StreamStatusNotification.stream_home_id = 8` to the canonical proto and both gateway-vendored
mirrors — an opaque id the gateway mints once per `yuzu_gw_agent` process instance
(`string:lowercase(binary:encode_hex(crypto:strong_rand_bytes(16)))`, 32 hex chars) and stamps on both
the CONNECTED and DISCONNECTED notification that instance ever sends; task 2 (`4b248b504`) adds a
nullable `agent_routes.stream_home_id` column (migration v3) plus the ASYMMETRIC tombstone predicate
**`stream_home_id IS NULL OR stream_home_id = $3`** (fixed pre-merge, see the PR-review-fix note below —
an earlier, buggy form of this predicate required the incoming value to also be empty) to
`GatewayRouteStore::deregister` — a STAMPED stored home id requires an EXACT match to be torn down,
never a row a stamped CONNECTED has since re-homed, which is what makes this safe across a
rolling gateway upgrade (mixed old/new-build nodes is the normal state of one); task 3 (`feabccea7`)
wires the caller's real `stream_home_id` through `AgentRegistry::set_gateway_route`/a new
`gateway_stream_home_id()` accessor and restructures `gateway_service_impl.cpp`'s `NotifyStreamStatus`
DISCONNECTED branch to resolve the fence ONCE, at the top, before any of the three teardown effects
(registry clear, store deregister, `gateway_sessions_`/`lost_race_sessions_` erase) run — a
design-review-mandated structural fix: fencing only a subset of the three is WORSE than the pre-#4324
unfenced behavior (it would leave a live re-homed session permanently untearable by its own future
events, a stale-placement trap). An oversized incoming `stream_home_id` (>64 bytes) is treated as
malformed and clamped to empty rather than rejected or used unbounded, counted via new
`yuzu_server_gateway_route_desync_total{op="announce_connected"\|"deregister",outcome="malformed_home_id"}`;
a genuine stale-home mismatch counts as
`{op="deregister",outcome="stale_home"}`. A regression test proving the core scenario end-to-end landed
in `tests/unit/server/test_gateway_route_wiring.cpp`. This slice's review RE-VERIFIED the
once-per-session property a second time before making the fence live
(`governance.d/ha-ws4-4324-stream-fence-reverification.md`) — no regression found, same conclusion as
4.2b's own re-verification. **PR-review fix, pre-merge (HIGH)**: external reviewer FortitudeEtc
(Codex+Kimi panel, with empirical reproduction) found the task-2 predicate's ORIGINAL form —
`stream_home_id = $3 OR (stream_home_id IS NULL AND $3 = '')` — wrongly required the incoming value to
also be empty before a stored-NULL row admitted it. Under the single-producer invariant a stored-NULL
home does not only mean "legacy, never stamped" — it can equally mean "this session's own
`announce_connected` (from CONNECTED) hasn't run yet," since the gateway dispatches CONNECTED and
DISCONNECTED as two independently `spawn_monitor`'d RPC workers with no ordering guarantee between
them. So an ORDINARY connect/disconnect (no re-home, just the first and only pair for a brand-new
session) could have its DISCONNECTED reach the server before its own paired CONNECTED; the original
predicate rejected that stamped, legitimate DISCONNECTED, the deregister/fence silently no-opped, and
the delayed CONNECTED then published a route for an already-dead stream — a regression vs. the
pre-#4324 unfenced behavior, reachable under ordinary operational churn with only the first pair
(distinct from, and reachable without, the FORWARD NOTE gaps below, which all require a second
CONNECTED/DISCONNECTED pair for the same session). Fixed to `stream_home_id IS NULL OR stream_home_id
= $3` (commit `f7f12bd59`), mirrored identically in the in-memory fence
(`gateway_service_impl.cpp`'s `home_matches`); a targeted Gate 8 re-review then caught a second stale
copy of the old predicate formula on `deregister()`'s own declaration comment (`5160e0eeb`, doc-only).
Both commits landed pre-merge in the same PR #4492. **Deliberately NOT closed by #4324**: if a stale `DISCONNECTED(home1)`
arrives BEFORE a live re-home's `CONNECTED(home2)` — two independent RPCs, no ordering guarantee
between them — the tombstone still wins and `announce_connected`'s `ON CONFLICT DO NOTHING` fallback
cannot re-arm a tombstoned row, so the re-home is silently unroutable in the directory until the next
full `ProxyRegister`. **Resolution UPDATED (WS-4 4.3a design review, 2026-09-18)**: the previously-stated
"`register_fresh`'s ordered epoch or an explicit re-arm path" was the WRONG mechanism — a
gateway-synthesized fresh session on re-home starves the agent's own heartbeat lease renewal,
reproducing the `#4246` #6 desync deliberately. `gateway_route_store.hpp`'s file-header FORWARD NOTE
now states the actual resolution: this gap is unreachable BY INVARIANT (agent-driven reconnect + the
gateway's `NOT_FOUND` refusal on an unknown session mean no producer of a same-session different-home
`CONNECTED` exists or is planned), backed by a standing design constraint on 4.3/4.4 plus a
server-side tripwire (folds into `#4464`), not a new CAS primitive. See that file's FORWARD NOTE for
the full resolution. The
`duplicate_connected` positive tripwire on
`yuzu_server_gateway_route_desync_total{op="notify_stream_status"}` that #4324's own issue checklist
explicitly deferred (it needs a `gateway_sessions_` value-type change reaching several call sites) is
tracked separately as `#4464`, filed alongside this slice's docs pass.

### 7a. Shared agent presence / health / scope population (new, per review)
`AgentRegistry` is **more than a stream router** — it is also the authoritative **live-agent set,
plugin/help catalogue, session lookup, and the population that scope evaluation runs over**, and scope
eval **drops agents absent from the local live registry** (`agent_registry.hpp:279`). Under
gateway-fronting a gateway replays only to its *currently-selected* upstream, so a second active
server would otherwise see a partial fleet and **mis-target scopes / under-report health**. Therefore
HA requires **shared agent presence**: liveness, per-agent plugin capability, and the scope-evaluation
population become **cross-instance state** (Postgres presence/health tables fed by gateway
registration/heartbeat, **read by every core replica**; presentation obtains it through core's API),
so scope resolution and the `yuzu_agents_connected` gauge are coherent across the core tier rather
than per-instance. This is its own workstream, not a
side-effect of the routing directory.

### 7b. Gateway cluster formation mechanism (`#4555` design, 2026-09-18)
`#4555` established that gateway multi-node cluster formation is **entirely unimplemented** — no
`net_kernel`/`net_adm`/peer-discovery code exists anywhere in `gateway/`, `gateway/config/vm.args.src`
hardcodes `-name yuzu_gw1@127.0.0.1` with a comment telling the operator to hand-edit it per node, and
`docs/erlang-gateway-blueprint.md`'s three named discovery options (static seed nodes / Kubernetes
headless service / AWS Cloud Map or Consul) are documented target-state, never built. This makes 4.3a's
`pg`-based cross-node routing (§7 above) component-complete-and-inert: `pg` group membership only
replicates across *connected* distributed-Erlang nodes, and nothing connects any today. This subsection
records the mechanism-choice decisions for closing that gap, made via a structured design interview
(`/grill-with-docs`) rather than picking from the blueprint's three options by inspection.

**Decision: target only the static/DNS-based discovery family for v1 — no Kubernetes or cloud-registry
discovery.** Yuzu ships zero Kubernetes deployment artifacts (no manifests, no Helm chart) anywhere in
the repo; every shipped topology is Docker Compose plus native Linux/Windows/macOS packaging, and the
precedent for "how a multi-node HA component ships" (WS-7, HA Postgres) is a Compose profile
(Patroni+etcd+HAProxy), not a Kubernetes one. Building Kubernetes- or cloud-provider-specific discovery
against a deployment target this repo cannot validate would be speculative work; the blueprint's Option
B/C remain a documented, explicitly deferred, pluggable future seam (same shape as the coordination
substrate's own Postgres-default-pluggable-for-SaaS pattern, §3 above) rather than v1 scope.

**Decision: peer discovery resolves DNS A records for a configurable seed name, not Kubernetes-specific
`inet_res` code.** The blueprint frames "static seed nodes" and "Kubernetes headless service via
`inet_res`" as separate options, but the underlying *mechanism* of the latter is just "resolve a DNS
name, get back multiple A records" — Docker Compose's own embedded DNS already does exactly this for a
scaled service (`docker compose up --scale gateway=N` resolves the service name to one A record per
replica) with zero Kubernetes-specific code and zero new infrastructure. A gateway node therefore
resolves a seed name (`YUZU_GW_SEED_DNS_NAME`, default `gateway` — matching the reference Compose
service name) to a set of addresses and attempts `net_kernel:connect_node/1` against each. This name is
a **separate config value from `cluster_id`** — `cluster_id` is a logical/database identifier an
operator names freely (a key into the Postgres routing directory), while the seed name is constrained by
whatever the deployment's actual DNS/Compose naming is; coupling the two forces an operator's freely-chosen
logical name to also be infrastructure's literal hostname (or vice versa). A separate
`YUZU_GW_SEED_NODES` env var (an explicit comma-separated address list), when set, **replaces DNS
resolution outright rather than merging with it** — a merge would let two independently-configured
sources silently interact (a leftover test override quietly contributing addresses alongside a working
DNS setup); "when set, this wins outright, full stop" is a simpler invariant, covering the air-gapped /
no-DNS / hand-pinned-IPs deployment case.

**Decision: plain A records, not TXT.** A TXT record could carry an explicit, free-form peer list
(including full node names, not just addresses) — but this only has value if a node's identity needs
more than its address. It doesn't (see below): once every replica shares one fixed short name and
differs only by address, an A record already carries exactly the needed information, and choosing TXT
would forfeit the "free with Compose's `--scale`" property (Compose auto-populates A records for a
scaled service; nothing auto-populates a TXT record, so an operator would be back to hand-maintaining a
list on every scale change — the static-list option this decision otherwise avoids, just relocated into
DNS). **Correction (Fable design review, 2026-09-18): the "free with Compose `--scale`" premise is false
for every shipped Compose file as they stand today** — all five gateway service definitions
(`docker-compose.reference-gateway.yml:97`, `.full-uat.yml`, `.viz-uat.yml`, `.demo.yml`) pin
`container_name:` (which Compose refuses to scale) and host-publish `50051`/`8081`/`9568` (which would
collide across replicas). This is a real, currently-false claim, not a hypothetical — see the new
scale-capable-rig decision below, which `#4555` must ship alongside the mechanism for the premise to
hold in practice.

**Decision: gateway node identity becomes dynamic — fixed short name, host part resolved at boot —
rather than the current hardcoded-per-node scheme.** `vm.args.src`'s literal-per-node `-name` is
incompatible with Compose's `--scale`: every scaled replica boots from the identical image and
environment, so they cannot each carry a distinct hardcoded name. Gateway nodes are genuinely
interchangeable (no operator-assigned per-node identity is needed beyond address), so the fix is
foundational rather than incidental to discovery: every node uses the same short name (e.g. `yuzu_gw`),
with the host part **resolved at boot to an IP LITERAL — never a hostname string.** **Correction (Fable
design review): the original wording here ("auto-detected via the node's own resolvable hostname")
does not interoperate with A-record-based dialing and would have been unreachable in practice.** The
dialer only ever has the IPs a seed-name lookup returned, and constructs peer node atoms as
`yuzu_gw@<ip>`; the OTP distribution handshake (`dist_util:recv_challenge`) requires the target's own
registered name to match the dialed name EXACTLY, and a Docker PTR lookup on a container's IP returns
the container name, not a matching short-ID hostname, so reverse-resolving a hostname back from an IP
does not rescue this. The corrected self-address determination is: `YUZU_GW_ADVERTISE_ADDR` if set
(explicit override, unchanged from the original decision) → else the address obtained by intersecting
the seed name's own resolved set with this node's local interfaces (`inet:getifaddrs()`) — i.e. "which
of the addresses my peers would also see, is one of mine" — → else resolve this node's own hostname to
an IP (not use the hostname string itself) as a last resort. `YUZU_GW_SEED_NODES` entries (the static
override) are likewise addresses, expanded to `yuzu_gw@<addr>`, never bare names. Two-nodes-on-one-host
dev/test rigs keep a short-name override (matching the 4.3a `peer`-based test suite's own
`peer:random_name`-with-shortnames pattern, `yuzu_gw_registry_multinode_tests.erl`), since two nodes
literally sharing one address need distinguishing names — this is the one case "nodes are interchangeable,
identity is address-only" does not cover, and it is a test/dev-only exception, not a normal-operation path.

**Decision: WHERE dynamic naming happens must preserve the existing distribution-cookie boot guard's
ordering (Fable design review finding, not in the original interview).** relx's `.src` config
substitution cannot run code, so "resolve an address, then set `-name`" needs either (a) an entrypoint
wrapper that computes `YUZU_GW_ADVERTISE_ADDR` and substitutes it into `vm.args.src`'s `-name
yuzu_gw@${YUZU_GW_ADVERTISE_ADDR}` before the relx boot script starts the (already-distributed) VM, or
(b) starting the VM non-distributed and calling `net_kernel:start/2` from application code once the
address is known. **(a) is the required shape for `#4555`**: `yuzu_gw_app:check_distribution_cookie/0`
(`yuzu_gw_app.erl:28`) runs at application boot and its `evaluate_cookie('nonode@nohost', _, _) -> ok`
clause (`:93-94`) is written assuming distribution is already up by the time application code runs — under
shape (b) that clause silently short-circuits the guard into a no-op on every production boot, reopening
`#659` (the known-cookie fail-closed guard) as dead code. If a future change genuinely needs shape (b)
for some other reason, moving the cookie check to run strictly after `net_kernel:start/2` succeeds is a
required part of that same change, not an incidental cleanup.

**Decision: a minimum distribution-cookie length floor ships in this same slice (Fable design review
finding, not in the original interview).** DNS-sourced dial targets change the distribution-cookie
threat model in one specific way beyond the existing boot guard: the OTP handshake has the INITIATOR
send `MD5(cookie ‖ peer_challenge)` first, before the peer proves anything back — so anything able to
influence what the seed name resolves to (a compromised/misconfigured DNS answer) gets an offline
brute-force oracle against the cookie from a legitimately-configured node dialing out, which an inbound
attacker against a normal listener never gets. `evaluate_cookie` (`yuzu_gw_app.erl:95-106`) today only
denylists a few known-default substrings — a short custom cookie of any other value passes. `#4555`
adds a minimum length floor (Fable's suggested figure: 32 chars) to that check, keeping the existing
`YUZU_GW_ALLOW_DEFAULT_COOKIE` dev/CI override as the escape valve (no shipped Compose file sets a
custom cookie today — all currently rely on that override, so this floor cannot regress an existing
production deployment that already has a real cookie configured, only one relying on the override, which
is explicitly documented as insecure already). A CIDR/RFC1918 allow-list on resolved addresses was
considered and **rejected** as the wrong control here: a DMZ or a cloud VPC subnet is also RFC1918-shaped,
so "private range" is not the same predicate as "inside my trust zone" (`CONTEXT.md`'s own "Gateway
cluster" term already states clusters must not span a DMZ or a WAN) — the cookie is the actual security
boundary and should be strengthened directly rather than proxied through an address-range heuristic that
doesn't track the real one. Migrating the distribution protocol itself to `-proto_dist inet_tls` over the
internal CA is a design item, not this slice's scope and not yet shipped: gateway distribution
remains unencrypted, outside the PKI, and relies on a trusted, firewalled cluster network. `#4555` also pins
`inet_dist_listen_min`/`inet_dist_listen_max` in the kernel config (today the distribution port is
randomly chosen per boot and therefore unfirewallable on a bare-VM deployment) and documents that fixed
range as what an operator firewalls alongside the existing mgmt-plane (`:50063`) and agent-edge
(`:50051`) guidance.

**Update (2026-11-17, WP09 / security scan finding F24).** The paragraph above is kept as history. Today:
no `vm.args.src` fallback cookie exists; the container entrypoint and the systemd unit's `ExecStartPre`
(one shared policy, `deploy/docker/gateway-cookie-policy.sh`) refuse an unset, published-default, short
(< 32), over-long (> 255) or unsafe-character cookie before the VM starts; and `YUZU_GW_ALLOW_DEFAULT_COOKIE=1`
does not mean "run with the published default": the entrypoint substitutes a random per-boot cookie, so
replicas on the override are singletons that cannot cluster. The `inet_tls` migration is tracked as #8158
(decision pending; owner: Fraser Jarvis; review by 2027-02-17).

**Decision: `#4555` ships a scale-capable reference Compose rig alongside the mechanism (Fable design
review finding).** Per the correction above, no shipped Compose file can actually exercise `--scale
gateway=N` today (`container_name:` blocks it; host-published `50051`/`8081`/`9568` would collide across
replicas). Without a rig that can actually scale, the "free with Compose" property this whole design leans
on is unverifiable in this repo, and a future reader has nothing to run to confirm the mechanism works.
`#4555` therefore drops `container_name:` and the host-published gateway ports on at least one reference
Compose variant suited to demonstrating a multi-node cluster (agents inside the same Compose network
reach a scaled `gateway` service by its DNS name/port directly — they do not need the host-publish that a
single-node demo rig uses for host-side access).

**Decision: `#4555` owns an always-on discovery/redial loop, not a boot-time-only attempt — periodic
adjacency/health tracking remains 4.4's scope (revised from the original interview finding, Fable design
review).** The original reasoning — "Erlang distribution connections are symmetric once established, so
a newly-added node dialing outward at its own boot suffices" — does not hold in this codebase specifically:
`gateway/config/sys.config` and `sys.config.prod` both set **`{connect_all, false}`** (the blueprint's own
prescription, deliberately chosen to avoid transitive auto-mesh gossip). With `connect_all` false, `pg`
(which 4.3a's `lookup_remote/1` depends on) only ever sees membership across nodes THIS node has itself
connected to — there is no `global`-driven self-healing of a partial mesh. A node that reaches only some
of its resolvable peers at boot (a peer's `epmd` up but its own node not yet registered at the moment of
the dial attempt, a transient DNS timeout, a `net_ticktime` disconnect after a network blip) stays
permanently partially-meshed with nothing to ever redial it — the fail-open decision above already says
the node "keeps retrying in the background," and an always-on retry loop **is** a periodic re-resolver;
the only real design freedom was ever its stop condition, and "stop on first success" was the actual gap.
`#4555`'s loop is therefore: on a **fixed interval, indefinitely** (unchanged from the original
retry-cadence decision — no backoff, matching this codebase's existing fixed-interval retry idiom), resolve
the seed name (or use the static override), subtract already-connected nodes, and `net_kernel:connect_node/1`
each remaining address — a no-op against an already-connected peer, so the steady-state cost is one DNS
query plus N cheap no-ops per interval. This loop is the full extent of `#4555`'s scope: it owns *whether
a mesh forms and stays formed*, not *what a node knows about its peers' health/load* (adjacency table,
CPU/memory gossip, latency-based rebalancing) — that remains 4.4's `yuzu_gw_cluster` gen_server, layered
on top of the mesh this loop maintains.

**Decision: ship two metrics plus an alert, not one gauge (revised from the original interview finding,
Fable design review).** A single connected-peer-count gauge cannot distinguish "resolved 3 peers, connected
to only 1" (a real problem — most likely a per-pair cookie mismatch, since `net_kernel:connect_node/1`
reports that failure mode only as a bare `false`, no detail) from "resolved 1" (a different problem — wrong
seed name, or a genuinely single-node deployment, which is not itself an error). `#4555` ships
`yuzu_gw_cluster_peers_resolved` and `yuzu_gw_cluster_peers_connected` as separate gauges, plus a
`yuzu_gw_cluster_connect_failures_total` counter, and a `docs/prometheus/yuzu-alerts.yml` rule firing when
`peers_resolved - peers_connected > 0` holds for a sustained window (routed to `sre` + `architect` per
`docs/observability-conventions.md`, same as every other alert-rule change) — closing the same
fail-open-means-silent-by-design gap the original single-gauge decision identified, but with enough
resolution for an operator to tell which runbook applies.

### 7c. `gateway_node` convergence + session writeback (WS-4 4.4, `#4246` #6, 2026-09-20)

**Status: CLOSED.** Finding 6b (§7's "`gateway_node` convergence is a first-class requirement") and
`#4246` #6 (the discarded-replay-response desync) were named together as WS-4 4.4's scope in
`docs/ha-delivery-matrix.md`. Closed as one slice because a pre-implementation Fable adversarial design
review found they share a root cause and rejected the originally-proposed two-mechanism design outright.

**The originally-proposed design (REJECTED).** (A) a periodic `ReplicaSafe` background pass that
read-repairs `AgentRegistry`'s in-memory `gateway_node`/`cluster_id` from the durable
`GatewayRouteStore` row on an exact session-id match; (B) a gateway-side writeback that adopts a
server-minted replacement session id from the replay `ProxyRegister` response into `yuzu_gw_registry`
and the live `yuzu_gw_agent` process.

**Why it was rejected.** (A) would publish a directory-sourced route with an EMPTY capability set — the
directory does not carry `wire_capabilities`, and dispatch DENIES any command to an agent with no
advertised capability for it (`gateway_capability_missing`, `agent_registry.cpp`), so the "converged"
route would be a LOUD deny, not a working one. (B) is explicitly prohibited by
`gateway_route_store.hpp`'s own FORWARD NOTE ("NEVER write back a server-minted session to a gateway
whose agent still holds the original") and would not have worked regardless: an agent's own heartbeats
are stamped with the AGENT's session id and forwarded verbatim by the gateway
(`yuzu_gw_heartbeat_buffer.erl`) — the gateway cannot retroactively make heartbeats agree with a
different, server-chosen id.

**The real root cause the review surfaced (not previously named anywhere in this ADR or the matrix):**
`GatewayUpstreamServiceImpl::ProxyRegister` called `AgentRegistry::register_agent` — which ALWAYS
allocates a brand-new `AgentSession` and installs it over any prior one — UNCONDITIONALLY, before
deciding whether the call was a fresh registration or a re-announce of an already-known session. Every
circuit-recovery replay, even the ordinary same-replica "known session" case with no core restart
involved, therefore wiped `gateway_node`/`wire_capabilities`/`stream_home_id` in memory — live,
reachable, single-replica, no active-active needed. This is finding 6b's actual dominant cause, not the
one-lost-`NotifyStreamStatus`-call framing the original finding described.

**The shipped fix.** `ProxyRegister` now decides ADOPT-vs-REFUSE for a presented session BEFORE calling
`register_agent` at all: whenever `GatewayRouteStore` is configured, the store's own verdict governs —
`gateway_sessions_` is consulted only when no store exists (nothing else to fence with). ADOPT (the
response always carries the presented session, never a fresh mint) when `GatewayRouteStore::renew_leases`
proves the durable row still belongs to it, or the new guarded CAS `GatewayRouteStore::reclaim_tombstoned_session`
re-arms a TOMBSTONED (or entirely absent) row under it (`0` on a brand-new row, untouched on a re-armed
tombstone — either way no higher than anything `register_fresh`'s `nextval` mints, so a genuine
concurrent or later `register_fresh` always still wins regardless of commit order); REFUSE
(`FAILED_PRECONDITION`, nothing installed, no `register_agent` call)
when the row is LIVE under a DIFFERENT session — a genuine stale/zombie replay. `register_agent` still
ran after every ADOPT and wiped the placement trio (until #5649: a replay of a held live session no longer reaches it, §7g Update 2026-12-02) (fixing that in place was rejected too — see
below) — convergence instead comes from the gateway: on a successful ADOPT, `yuzu_gw_upstream.erl`'s
replay handler tells the still-verified-live `yuzu_gw_agent` process (`reannounce/2`) to re-send its OWN
already-known CONNECTED (same session, same `stream_home_id`, same node/cluster/capabilities) through
the ordinary, already-tested `NotifyStreamStatus` → `set_gateway_route` path. On a REFUSE, the gateway
feeds its circuit breaker a SUCCESS (the server answered authoritatively; this is not an outage) and
calls `yuzu_gw_agent:disconnect/1` to force the agent-driven reconnect that is the only sanctioned
recovery for a superseded session (per the FORWARD NOTE). A pre-existing, latent bug in
`yuzu_gw_upstream.erl`'s `do_rpc` was fixed as part of shipping this: its error-clause pattern matched a
shape (`{error, {Status, Message, Trailers}}`, a 2-tuple whose 2nd element is a 3-tuple) that
`grpcbox_client:unary/5` has never actually returned (the real shape is a 3-element tuple, `error` +
`{Status, Message}` + a trailers map) — unreachable before 4.4 because no prior caller on this RPC path
ever received a real non-OK, non-transport grpc status; 4.4's `FAILED_PRECONDITION` is the first.

**Deliberately scoped OUT of 4.4:** after an outage longer than the reap grace window (270s: 90s TTL +
180s grace), `GatewayRouteStore::reap_stale_routes` tombstones rows faster than the registration-replay
drip (paced at `replay_spacing_ms`, ~20ms/agent) can reach every agent at fleet scale — every agent the
drip reaches after its row is tombstoned hits the reclaim path correctly (this is exactly what
`reclaim_tombstoned_session` is for), but a large fleet recovering from a long outage will see a
transient wave of `session_superseded`-adjacent reclaim activity rather than instant convergence.
Filed as `#4627`. Related hardening filed alongside it: `#4628` (`reclaim_tombstoned_session`
absent-row/deregister-race/cross-txn edge cases), `#4629` (a defensive session-match guard on the
REFUSE path's `disconnect/1` call), `#4630` (backpressure/alerting for a caller stuck REFUSE-looping),
`#4631` (a concurrency test for the `register_fresh`-vs-`reclaim_tombstoned_session` epoch-ordering
argument), `#4632` (`?MAX_NOTIFY_INFLIGHT` sizing/observability, now on this mechanism's critical
path).

**Round-2 review (post-implementation Fable pass) found three real bugs and one narrow gap in the
first cut, all fixed before push:**
- **F1 (BLOCKING, the most severe):** the FIRST version of the adopt decision let an in-memory
  `gateway_sessions_` hit ADOPT a session WITHOUT consulting the store at all. `gateway_sessions_` is
  erased ONLY by a DISCONNECTED — so a gateway-uplink partition longer than 270s, with core itself
  still UP (no restart), left a session "known in memory" long after its row was tombstoned and then
  hard-deleted: the in-memory ADOPT still fired, `register_agent` still wiped placement, and the
  reannounce's `announce_connected` UPDATE missed (session already NULL) with its fallback INSERT
  no-oping against the tombstone (`ON CONFLICT DO NOTHING`) — the route never recovered, contradicting
  this section's own "CLOSED" claim for exactly the partition case deferral #2 (now the sole remaining
  deferral, above) describes. The SAME short-circuit also let a genuine ZOMBIE through: an agent that
  reconnected to a DIFFERENT gateway node under a new session S2 (installing a correct, live directory
  row) while THIS node's stale local ETS entry for the old session S1 was still intact would ADOPT S1
  on memory alone and overwrite S2's live placement — the store already knew the right answer (REFUSE)
  and was never asked. **Fixed:** whenever `GatewayRouteStore` is configured, the decision now ALWAYS
  runs `renew_leases` then (if needed) `reclaim_tombstoned_session` — memory is consulted only when no
  store exists at all. No added DB round trip (the renew this replaced was already happening,
  differently gated, in the pre-fix code).
- **F2 (BLOCKING):** `yuzu_gw_upstream.erl`'s `?MAX_NOTIFY_INFLIGHT` (10) cap dropped a CONNECTED/
  DISCONNECTED notify with only a debug log, no telemetry — invisible, and this slice's own reannounce
  mechanism turns that into a burst (one CONNECTED per replayed agent at ~20ms) exactly when the
  server is also absorbing the replay wave, an I6a false-assurance shape: an ADOPTED, "reannounced"
  agent whose notify got silently dropped looks fully converged from the outside (it renews heartbeats
  fine) while `gateway_node` stays empty and every dispatch to it 404s via `send_to`'s null-stream
  branch. **Fixed:** both drop reasons now emit `[yuzu, gw, upstream, notify_dropped]` telemetry
  (`reason` = `circuit_open` | `at_capacity`, mirroring the Guardian-forward path's existing
  `forward_dropped` counter); the replay drip additionally backs off (retries the SAME queue head,
  not advancing it) whenever `notify_pids` is already at the cap, so a reannounce is never queued into a
  notify budget already known to be full.
- **F3 (BLOCKING, same class as the `do_rpc` fix above):** `yuzu_gw_heartbeat_buffer.erl` had the
  IDENTICAL impossible error-clause shape — a real grpc status on `BatchHeartbeat` (e.g.
  `RESOURCE_EXHAUSTED` on an oversized batch, reachable today) would crash the heartbeat-buffer
  process with a `case_clause` exception. Fixed the same way, with a regression test asserting the
  process survives and the buffer is retained.
- **N1 (non-blocking, fixed anyway):** the `connecting`-state `upstream_reannounced` handler
  originally no-op'd on the (incorrect) assumption that `stream_ready`'s transition to `streaming`
  re-sends CONNECTED — it does not; `init/1` sends this process's ONLY CONNECTED before the state
  machine ever reaches `connecting`. An ADOPT landing in that narrow pre-Subscribe window left
  placement unrecovered until the session's next full disconnect/reconnect. Fixed to re-announce from
  `connecting` too, using the same `Data` fields `streaming`'s clause already reads.

**Round 3 (full `/governance` pipeline, post-round-2) found three more BLOCKING clusters — all fixed
before push, none deferred:**
- **sec-H1 (BLOCKING):** round 2's reannounce fix converges placement only when its ONE-SHOT
  `notify_stream_status` cast is actually delivered — a drop at `?MAX_NOTIFY_INFLIGHT` capacity or
  during a circuit-open window (exactly the condition a fleet-wide reconnect storm produces) left the
  row's `cluster_id` permanently NULL, and — this is the part round 2 missed — BatchHeartbeat's own
  `renew_leases` call kept extending `lease_until` on that same row FOREVER, on every heartbeat,
  regardless of whether `cluster_id` had ever converged. The agent stays fully connected and
  heartbeating; the route stays permanently non-`routable`; nothing ever re-tombstones the row for a
  later `reclaim_tombstoned_session` to fix. Fixed at the root: `renew_leases`'s `SET lease_until=...`
  is now a `CASE` that LEAVES `lease_until` untouched when `cluster_id IS NULL` — heartbeat renewals
  become a no-op for an unconverged row instead of an indefinite lease extension. **Correction (final
  pre-push adversarial pass, below): this alone is not sufficient for the row shape this bug actually
  produces** — a `register_fresh` row's `lease_until` is NULL from creation (never set until
  `announce_connected` runs), so freezing `lease_until` protects nothing for it; `reap_stale_routes`'s
  sweep (a) (expired-lease tombstoning) requires `lease_until IS NOT NULL` and never sees this row at
  all. The row this bug actually strands is only reachable by sweep (b), the tombstone/never-announced
  purge, which keys on `updated_at` — and `renew_leases` was still bumping `updated_at`
  unconditionally too, resetting that purge clock on every heartbeat. The complete fix extends the same
  `CASE` to `updated_at`. Once both columns freeze, an unconverged row's `updated_at` stops advancing,
  sweep (b) hard-deletes it after `kTombstonePurgeAgeSecs`, and a subsequent `reclaim_tombstoned_session`
  (row absent, same code path as a real tombstone) or a fresh `register_fresh` admits the agent's next
  replay or natural reconnect cleanly. This closes the loop only as far as making the stuck row
  DELETED and OBSERVABLE (the next heartbeat's route lookup surfaces as the `shortfall` desync outcome)
  — it is not an instant self-heal; actual re-convergence still requires that next circuit-recovery
  replay or agent-driven reconnect. A CONVERGED row is completely unaffected: `announce_connected` is
  the sole writer of `cluster_id` and always grants a full, uncapped fresh lease (and stamps its own
  `updated_at`) on every genuine CONNECTED, independent of anything `renew_leases` did beforehand.
- **NEW-1/NEW-2 (BLOCKING, a truth-contradiction, not just a code gap):** round 2's own claim
  ("both drop reasons now emit... telemetry ... mirroring the Guardian-forward path's existing
  `forward_dropped` counter") was FALSE as shipped — `[yuzu, gw, upstream, notify_dropped]` was
  emitted by `yuzu_gw_upstream.erl` but never added to `yuzu_gw_telemetry.erl`'s `?EVENTS` list,
  `handle_event/4` clauses, or `declare_metrics/0`, so `telemetry:execute/3` on it was a pure no-op —
  the drop was exactly as invisible as before round 2's "fix". Two independent Gate 6 reviewers
  (compliance-officer, enterprise-readiness), in the same parallel wave, each independently read the
  ADR prose and flagged the same false claim without being told to look for it — the strongest kind of
  convergence this pipeline produces. Fixed: `notify_dropped` is now a real `?EVENTS` entry with a
  `handle_event/4` clause and a `yuzu_gw_upstream_notify_dropped_total{reason}` counter, mirroring
  `forward_dropped` exactly, plus a NEW test file (`yuzu_gw_telemetry_tests.erl`) that fires the event
  through the REAL attached handler (no `telemetry` mock) and asserts the Prometheus counter moves —
  closing a blind spot every OTHER producer module's own tests share (they all mock `telemetry:execute`
  itself, which can prove the emission call happened but can never catch a consumption-side wiring gap
  like this one).
- **UP-4/COMP-6 (BLOCKING):** the replay-ADOPT decision's `renew_leases`/`reclaim_tombstoned_session`
  calls were fail-OPEN on a degraded Postgres read (`adopt = true`), converting every replay in that
  window into an unconditional, uncheckable ADOPT — bypassing the ENTIRE stale/zombie-refusal mechanism
  this slice exists to add, at exactly the moment (a fleet-wide reconnect storm also stressing Postgres)
  a genuine zombie replay is most likely. This is a materially different risk than this file's other
  fail-open sites tolerate (a degraded `renew_leases`/`announce_connected` elsewhere just yields
  premature lease-staleness — bounded, low-consequence); a wrong ADOPT here actively installs a
  placement that may belong to a genuine zombie session, overwriting a healthy replica's correct one.
  Fixed to fail-CLOSED (`UNAVAILABLE`), mirroring `register_fresh`'s own established precedent for
  exactly this class of decision — a wrong answer worse than a refusal.
- Also fixed, cheaply, in the same pass: a fourth real `grpcbox_client:unary/5` return shape
  (`{http_error, {Status, Message}, Trailers}`, a non-grpc-layer HTTP error) was left uncovered by
  round 2's `do_rpc` fix in BOTH `yuzu_gw_upstream.erl` and `yuzu_gw_heartbeat_buffer.erl` — same
  crash class, closed the same way, each with its own regression test (consistency-auditor c-1 /
  chaos-injector CH-2, which explicitly recommended fixing this now rather than deferring it).

**Round 3, final pre-push adversarial pass** (a third, targeted Fable review of the round-3 fixes
specifically) found the sec-H1 fix above incomplete as first shipped (corrected in place above) and one
further, deliberately-deferred limitation:
- **UP-4 mid-drip stranding (deferred, `#4634`):** the UP-4 fail-closed fix is the right call — an
  `UNAVAILABLE` from a degraded Postgres read during the replay-ADOPT decision must refuse rather than
  silently ADOPT — but the registration-replay drip (`yuzu_gw_upstream.erl`) has no retry mechanism for
  a dropped entry: that agent's replay is popped from the queue and not re-queued, and the pre-existing
  replay-reseed mechanism only fires on a genuine circuit-breaker recovery transition, which this single
  degraded read does not guarantee. An agent whose replay hits exactly this window can stay
  gateway-connected but server-unknown until it disconnects and reconnects on its own. This gap
  pre-dates WS-4 4.4 (no dropped replay entry was ever retried); the fail-closed fix makes it reachable
  via one additional trigger. Filed as `#4634` rather than fixed in this slice, per the review's own
  offered alternative (a bounded re-queue-at-tail retry is more invasive than this slice's remaining
  budget justifies).

**Post-build review (PR #4636, FortitudeEtc — an independent Kimi+Codex empirical panel, cross-examined
and adjudicated) found and fixed 2 more real, HIGH, BLOCKING bugs before merge — both downstream of the
durable store's own (already-correct) fencing, in code the internal `/governance` pass on this PR did
not cover:**
- **BLOCKER 1 — a concurrent fresh registration could be silently overwritten in memory by a stale
  replay's later install.** `ProxyRegister`'s decide phase (`renew_leases`/`reclaim_tombstoned_session`,
  proving a presented session still owns the row) and its own install
  (`register_agent`/`register_fresh`/`map_session`/`gateway_sessions_`) had no lock spanning the two.
  `AgentRegistry::register_agent`'s own two-phase guard only catches a second `register_agent` call that
  STARTS during THIS call's device-token-revoke window — not one that already ran to completion
  beforehand — so if an entirely separate, fresh `ProxyRegister` for the SAME agent (session S2)
  completed in full between a replay's (session S1) decide phase and its own `register_agent` call
  (ordinary reconnect-storm timing, no partition required), the replay's install would silently
  overwrite S2's in-memory `AgentSession` — wiping its `gateway_node`/capabilities — while the durable
  store stayed correctly on S2 (the replay's own adopt path issues no store write of its own). End state:
  store = S2 (correct), in-memory registry = S1 (stale); `send_to` dispatches via the registry, so
  commands to the live S2 agent misroute or drop, with nothing self-healing via heartbeats
  (`BatchHeartbeat` validates against `gateway_sessions_`, which still has S2 acked). Fixed with a
  per-agent striped lock (`GatewayUpstreamServiceImpl::registration_lock_for`, one `std::mutex` per
  `agent_id`, never a single global lock) held across the ENTIRE decide→install span — unrelated agents'
  registrations never contend, and the two calls for one agent can no longer interleave at all.
- **BLOCKER 2 — `NotifyStreamStatus`'s CONNECTED publish was session-blind, contradicting this ADR's own
  claim.** The RPC's session check (`gateway_sessions_`) only confirms the presented `session_id` is SOME
  live entry for this `agent_id` — not that it is the agent's CURRENT session (multiple sessions coexist
  there until each is individually torn down by its own DISCONNECTED). It then called
  `AgentRegistry::set_gateway_route`, which took NO session parameter at all and unconditionally
  overwrote `agents_[agent_id]`'s node/capabilities/`stream_home_id` — its sibling
  `gateway_stream_home_id` accessor, two functions below it in the same file, already had exactly this
  session guard; `set_gateway_route` simply never adopted it. A delayed CONNECTED for a session already
  superseded by a genuine newer registration could therefore clobber the live session's route in memory
  before the durable store even got a chance to reject the matching `announce_connected` write. The
  PRE-EXISTING regression test for this exact scenario asserted only the store row, never the registry
  object, so it stayed green while the registry was silently corrupted — and this ADR's own §7c prose
  (the SESSION GUARDS description this bullet corrects) read as an end-to-end guarantee that was, until
  this fix, store-only. Fixed by making `set_gateway_route` take and check `session_id` against the
  currently-installed session (mirroring `gateway_stream_home_id`'s guard exactly), returning `false` on
  a mismatch; `NotifyStreamStatus` now rejects the RPC outright (`acknowledged=false`, a new
  `yuzu_server_gateway_route_desync_total{op="notify_stream_status",outcome="stale_connected_session"}`
  counter) rather than falling through to a now-meaningless store write.

Both fixes carry new regression tests in `tests/unit/server/test_gateway_route_wiring.cpp`: a
deterministic concurrency test for BLOCKER 1 (a new `proxy_register_interleave_hook_for_test_` seam
mirroring `AgentRegistry`'s own Gate-5 interleave-hook pattern — spawns a competing fresh registration
from inside the replay's own critical section and proves it cannot complete until the lock releases,
with every cross-thread observation routed through plain atomics rather than Catch2 assertions, which
are not thread-safe) and an extended registry-level assertion on the existing stale-CONNECTED test for
BLOCKER 2 (checks `gateway_has_wire_capability`/`gateway_stream_home_id` against the CURRENT session,
not just the store row). Full targeted suite green after both (506 test cases, 9876 assertions). Also
corrected in the same pass: the SESSION GUARDS section in `gateway_route_store.hpp` and this file's own
"cannot overwrite or tear down a newer re-home" claim were STORE-ONLY when first written, not the
end-to-end guarantee they read as — now genuinely end-to-end after BLOCKER 2; and a truncated
mid-sentence comment at `gateway_route_store.cpp:383` that the original governance ledger had
incorrectly recorded as already fixed (a corrective ledger row was appended — ledgers are append-only,
so a wrong disposition is never edited in place, only superseded by a later row for the same
`finding_id`).

**The `yuzu_gw_cluster` gen_server** (adjacency/health/CPU/latency-based rebalancing gossip, named as
"remaining 4.4 scope" in §7b's `#4555` decision text) is judged OUT of WS-4 4.4's actual scope: the
WS-4 gate exists because "commands can't reach agents" (`docs/ha-delivery-matrix.md`), and gossip-based
peer health/rebalancing is a capacity/load-balancing feature, not a reachability one. Tracked separately,
not a WS-4 gate item: as of 2026-10-13 that tracker is **WS-15** in `docs/ha-delivery-matrix.md`
(roadmap 7.1.1, #5759), paired with WS-13's agent-side failover (roadmap 14.2, #291).

**Update (2026-10-01, #1197 - server-side unknown-session verdict; INERT until the gateway consumes it).**
`BatchHeartbeatResponse` gained `repeated string unknown_session_ids = 2` and
`bool unknown_session_ids_truncated = 3` (`proto/yuzu/gateway/v1/gateway.proto` and its two gateway
mirrors; field 4 left free), and `GatewayUpstreamServiceImpl::BatchHeartbeat` now fills them. **No
gateway code reads them yet** - the consumer (replaying the sessions the gateway holds locally through
the existing replay drip) is a separate change tracked in #1197, so this change does not fix #1197: a
server that restarts and loses its in-memory `gateway_sessions_` still does not learn the gateway's
sessions until the gateway-side replay lands. An old gateway ignores the new fields (proto3 unknown
fields), so the wire is unchanged in behaviour. There is deliberately no presence marker: a server that
predates the fields and a server with nothing unknown are indistinguishable, and the gateway's only
correct action in both cases is today's behaviour (no replay).
- **What the list means.** *(Updated 2026-10-11, §7f.)* The distinct session ids in this batch that
  the answering replica does not hold: either the durable `GatewayRouteStore` directory does not know
  them, or the directory knows them but this replica has no local `gateway_sessions_` entry for them
  (a store-only resolution, e.g. after a server-only restart; the gateway replays `ProxyRegister` to
  rebuild the local registry). A session whose directory read failed and that this replica holds no
  local hint for, and a session id matching more than one directory row, is neither acked nor listed
  (a locally hinted session is still acked during a failed read). Without a route store it is the
  original per-replica in-memory verdict.
- **Bounds.** At most `kMaxUnknownSessionIdsPerResponse` = 4096 ids are listed (about 260 KiB at 64
  bytes each); past that `unknown_session_ids_truncated` is set and one warn names listed/total. The
  listed subset is unordered-set order, deliberately not sorted, so an omitted id is typically reported
  again when that agent next heartbeats (30 s by default), not on the next gateway flush; that is not
  guaranteed when a batch carries a very large number of distinct unknown ids (only 4096 are listed per
  response, an arbitrary subset; the gateway forwards agent heartbeats verbatim, so one agent can
  contribute many ids). The 64-byte per-id cap
  (`kMaxGatewaySessionIdLen`) is applied only AFTER the local/directory lookup misses: a
  reclaim-absent `ProxyRegister` adopts a gateway-presented id of any length, so capping first would
  silently stop ingesting a known session. An empty unknown id is skipped; an over-length unknown id is
  never listed and is counted per entry under
  `yuzu_server_gateway_route_desync_total{op="batch_heartbeat",outcome="malformed_session_id"}`. A
  session that legitimately holds a longer-than-64-byte presented id is therefore counted malformed and
  never listed after a server restart (by design; ids this server mints are 43 bytes).
- **Multi-replica statement (design intent, inferred from code reading; no multi-replica run exists;
  not verified until the gateway-side replay ships).** The verdict-then-replay reconcile is intended to
  be correct and bounded on one core replica. On several replicas it would converge in one round only if
  the gateway's `BatchHeartbeat`, the replay `ProxyRegister` and the reannounce `NotifyStreamStatus` all
  reach the SAME replica during the reconcile. The shipped gateway uses ONE gRPC channel and therefore
  one HTTP/2 connection per upstream endpoint, so behind a layer-4 VIP it is connection-sticky; but
  stickiness lasts only for the lifetime of that HTTP/2 connection (a reconnect mid-reconcile, a GOAWAY
  or a load-balancer idle timeout can move the stream to another replica). Behind a multi-endpoint node
  list (the channel then picks an endpoint per RPC, round-robin) or a layer-7 per-RPC balancer it would
  converge only probabilistically: the replica that lacks the session keeps listing it, an arbitrary
  replica receives each replay, and a replica that ALREADY holds the session re-installed it through
  `register_agent` and wiped its placement until its own reannounce landed on it (that was true until #5649 made a replay of a held live session a no-op; see §7g Update 2026-12-02). A per-session replay
  guard planned for the gateway-side change bounds the replay RATE, not the NUMBER of rounds. Expected
  signature: `renew_leases`/`unknown_session` desync not decaying on some replica after both sides are
  upgraded. The durable cross-replica session lookup (WS-5, `#4246` #3) is the real multi-replica fix (it landed as §7f and is not sufficient on its own: see §7g item 3 and #5649);
  the safe-to-scale gate still forbids a second replica.
- **Lease window (observed on one local development rig with one agent, dev `3c8ac2c0c`; not
  reproducible from the repo; tracker #1197).** After a server-only restart a single-target command to
  an agent the new server does not know was still delivered while the lease and presence rows written
  when the OLD server last ingested that agent's heartbeat were unexpired (remaining = 90 s, minus the
  age of that heartbeat at the moment of the kill, minus the downtime); heartbeats the new server
  receives for an unknown session extend neither, and an agent with no heartbeat ingested before the
  kill was refused from the first probe. Delivery was observed at 20, 50 and 80 s after the last
  ingested heartbeat and refusal at 125 s; the exact edge between 80 s and 125 s was not probed. The
  directory-fallback and presence-row mechanism is inferred from the forwarding log line, not traced.
  `/health` `agents.online` read 0 throughout, and the server did not recover in the observed windows
  (to about 125 s). An early successful command is therefore not evidence the reconcile is unnecessary.

**Update (2026-10-02, gateway heartbeat admission bound to the session's connection).** A gateway
session is bound to the connection whose `Subscribe` stream created it; `heartbeat/2` admits a heartbeat
only on that connection and only for a session the node holds. The `unknown_session_ids` verdict
(2026-10-01 note) therefore names only sessions the node held at admission time; it remains an advisory
snapshot (`gateway.proto`: it may be stale) and the replay keeps its own liveness, dedupe and pacing
rules. No wire or server change, and no agent change for the supported topologies; this change does not fix #1197.
A rejected agent re-registers through its `NOT_FOUND` recovery (cooldown from 2 s doubling to 300 s). That logic
exists from agent v0.13.0 (checked in the agent source at the v0.12.0 and v0.13.0 tags), but the released v0.13.0
and v0.14.0-rc6 agents wedge in their reconnect path with default settings (bug #2182, fixed by PR #5183, in no
release yet) and recover only with `--no-auto-update` (observed with both) or on a build that includes the fix;
v0.12.0 never re-registers by itself (observed; older versions were not tested). Upgrade the agents first, then the gateway, with a
build that includes the #2182 fix once released; until then restart an agent that stays rejected. Agents that do
not connect through the gateway are not affected. An older agent only
logs `Heartbeat failed` and, for persistent missing state, stays rejected until it is restarted or upgraded (a heartbeat
in the short take_pending to register_agent gap can succeed later without re-registration); that matters only when its
heartbeats are rejected: under a topology that breaks the one-connection assumption, against a gateway
running without the session index, after a gateway registry process restart or crash while connections
stay up (the registry recreates its tables empty; a node failover that leaves the session not held by the
surviving node is expected to behave the same, inferred, not tested), or, for released agents, after a
gateway process restart (observed in a graceful SIGTERM run with rc6, v0.13.0 and v0.12.0: the released agents did not notice the
lost `Subscribe` stream and got `NOT_FOUND` on the new gateway, and v0.14.0-rc6 and v0.13.0 then wedged; the
branch agent re-registered in 11 to 12 s with no rejections). Rollback is redeploying the
previous gateway (the only new state is the in-memory index; derived from the change, not run).
- **Connection key.** The key is the pid of the HTTP/2 connection process that carries the call, read
  through a typed accessor (as first shipped, added to a vendored grpcbox as its third `YUZU PATCH` site:
  `grpcbox_stream:connection_pid/1`, `connection_pid_from_ctx/1`; `YUZU_PATCH.md`; that copy is deleted,
  superseded by the gateway's own listener layer, which exposes `yuzu_grpc:conn_pid/1` and
  `yuzu_grpc_stream:conn_pid/1`), wrapped by
  `yuzu_gw_conn` (the only module the handlers call for keys). Every stream of one connection reports
  the same key. A call without a key (`undefined`) never matches, not even a session registered without
  one.
- **Admission.** `yuzu_gw_heartbeat_admission` decides from node-local state only (never `pg`, never the
  upstream server's view): the session index `yuzu_gw_sessions` (`{SessionId, AgentId, Pid, ConnKey}`,
  created by the registry in `init/1` beside the routing and pending tables), then, on a miss, the
  pending table. A pending session (Register done, `Subscribe` not yet admitted) is held to the
  connection that sent the Register (`conn_key` in the pending row; `lookup_pending_session/1` does not
  consume the row and treats an expired row as absent). Every rejection is the same gRPC `NOT_FOUND`
  `unknown session` and the heartbeat is never queued; the reason appears only in counters:
  `yuzu_gw_heartbeat_rejected_total{reason=unknown_session|no_connection|registry_unavailable}` and
  `yuzu_gw_heartbeat_session_mismatch_total{event="security"}`, all pre-seeded to 0 and ASCII-HELP, plus
  one rate-limited summary log line that never carries a session id. A rejected heartbeat has no resolved
  principal, so the observability carve-out applies (metric and a rate-limited summary log, no audit row). No alert rule
  ships yet.
- **Lookup primitive.** `yuzu_gw_registry:lookup_session/1` returns `{ok, #{agent_id, pid, conn_key}}`,
  `error` (not held on this node, or the process is no longer alive) or `{error, unavailable}` (the
  index table does not exist, for example while the registry restarts). Callers must treat
  `{error, unavailable}` as "not admitted", never as "no filter"; admission answers it with the same
  `NOT_FOUND`. A future consumer (the gateway-side replay) must handle all three shapes, and must not
  read `error` as "gone": it also covers a session that is only pending and the brief gap between
  `take_pending` and `register_agent`. `{ok, #{conn_key := undefined}}` means the session is held but
  never admits (it was registered without a connection key), not "not held". A consumer should use one
  lookup consistently: `lookup_session/1` is session-keyed and checks that the process is local and
  alive, while `lookup_local_session/1` is agent-keyed and has no node check. The server's
  `unknown_session_ids` verdict stays an advisory snapshot whatever a consumer does with this function.
  `error` also covers a pending session and the gap between `take_pending` and `register_agent`;
  `lookup_pending_session/1` distinguishes a pending session from that gap, but it does not distinguish
  the gap from an unknown or expired session (both lookups return `error` for each). The two also differ
  on age: `lookup_pending_session/1` treats a row older than the 120 s TTL as absent, while `take_pending`
  ignores the stored timestamp and still admits it until the 60 s sweep removes it, so a `Subscribe` can
  succeed on a row the lookup reports as absent. An `{ok, Map}` result can go stale before the caller
  acts, so a consumer treats it as advisory and re-checks at the act.
- **Lifecycle, as implemented.**

| Event | Index row |
|---|---|
| `register/2` succeeds upstream | pending row written with the Register connection's key (TTL 120 s, swept every 60 s) |
| `subscribe/2`: `take_pending`, then `start_agent` | pending row consumed; for the short interval before the agent process registers neither row exists and a heartbeat gets `NOT_FOUND` (accepted; the agent recovers through its existing re-register path) |
| `yuzu_gw_agent:init/1` calls `register_agent/7` | row inserted with the Subscribe connection's key; `maybe_cleanup` also removes the superseded process's row; `/5` and `/6` registrations carry `undefined` and admit nothing; an `undefined` session id is not indexed |
| agent process cleanup | `deregister_agent/3` is fenced on the caller's own pid and session: it always removes that session's row, and removes the routing row and `pg` memberships only while that pid still owns the agent id, so a process superseded by a newer registration cannot remove it. The unfenced `deregister_agent/1` remains (it removes whichever process holds the agent id, with that row's session entry) |
| registry `DOWN` for an agent pid | the session row goes only if the agent's routing row still names that pid |
| registry restart | all of its tables (routing, pending and sessions) are recreated empty; lookups answer `{error, unavailable}` while the table is absent and `error` afterwards, so heartbeats get `NOT_FOUND` and agents with the reconnect fix recover through their re-register path. Observed on a rig by killing the registry process with 4 real agents attached: `unknown_session` rose by 4 (one per agent), `registry_unavailable` stayed 0, and all 4 agents were admitted again within about 25 s without a manual restart |
| gateway restart | everything is gone and every connection is dropped; agents with the reconnect fix reconnect with fresh sessions (observed with the branch agent); released agents did not notice the lost `Subscribe` stream in a graceful SIGTERM run and need a restart if they stay rejected |
| upstream replay and `reannounce/2` | replay never writes the index directly; a forced disconnect of a superseded replay ends that agent process, and the fenced cleanup then removes its row |
| server-only restart | untouched: admission does not consult the server, so heartbeats are still admitted and the server's verdict stays advisory |

- **Supported topologies.** Agents connect to `:50051` directly, or through an L4 / TLS-passthrough path
  that keeps one TCP connection per agent. An HTTP/2-terminating or HTTP/2-multiplexing proxy between
  agents and the gateway is not supported for this check: it may cause repeated heartbeat rejection or share
  gateway-side connections across agents, removing the per-agent connection separation the check requires. It can
  spread one agent's calls over several connections (connection mismatches, counted by `yuzu_gw_heartbeat_session_mismatch_total` and shown
  as the `connection_mismatch=` count in the gateway summary log line, plus repeated re-registration)
  and removes the per-agent separation the check relies on. There is no topology knob and no
  `sys.config` change. Observed with a real C++ agent and two agents per run: behind an
  HTTP/2-terminating proxy (nginx `grpc_pass`, two agents) every heartbeat was rejected as a connection mismatch
  and none reached the server, while the agents still enrolled and received commands and re-registered
  on their back-off ladder (2 s doubling to a 300 s cap); behind an L4 TCP forwarder (nginx `stream`)
  there were no rejections. The agent-facing message is the same `unknown session` for every reason, so
  operators diagnose from the counters and the summary log. Not tested with a real agent: a multi-node
  gateway (a two-node registry unit test, `yuzu_gw_registry_multinode_tests`, exists) and a listener that
  requires client certificates (a test-client mutual TLS leg exists in
  `yuzu_gw_heartbeat_conn_rpc_tests`; the shipped listener does not require client certificates). Not
  tested at all: a multiplexing HTTP/2 proxy with upstream keepalive, fleet-scale storms, Windows service
  mode, a macOS agent, a real hot code load and a GOAWAY that the gateway itself originates (an injected one was run). The rig runs used
  gateway commit `1c145d78a` (the first plaintext run used `2e884bb9b`, which differs only in tests and
  docs); later fix commits (`605f117d2` index guard, `3431d20ea` `/readyz` `sessions_index`,
  `026830cd9` summary log state created at boot, and the round-2 code commits `e139c5e86` boot test and
  two comments, `9ad473534` counter HELP wording, `942fe5770` and `c2d040a66` test changes, `ab3986ec1`
  comments, and the round-3 code commit `21125cc3b` comment, HELP and test changes) were covered by eunit only
  (fix-agent runs) until a plaintext rig run at `1e9c9784d` exercised the boot path of the final gateway source. The
  commits after `1e9c9784d` are test, documentation and HELP text changes only (covered by eunit, not rig-run). The run record is
  [gateway-heartbeat-connection-binding-2026-10-03](../security-reviews/gateway-heartbeat-connection-binding-2026-10-03.md).
- **Connection close and GOAWAY.** Observed in the gateway's own tests with a test HTTP/2 client: the
  gateway's HTTP/2 server closes a connection as soon as it sends GOAWAY, so a `Subscribe` stream and
  its binding end with the connection (there is no drain period). A heartbeat that reaches the gateway
  on a different connection while the old `Subscribe` is still bound is rejected (`NOT_FOUND`,
  connection mismatch) and an agent with the reconnect fix recovers by re-registering. With the real C++ agent (a branch build) a
  graceful GOAWAY injected on the gateway-side connection by the tester (the gateway did not originate one) moved the
  next heartbeat to a new connection: the mismatch counter rose by one and the agent re-registered 16 s later.
- **Deploying.** The index table is created at registry init, so deployment needs a gateway restart;
  hot code upgrade is not supported for this change. Code loaded into a running node has no table: the
  registry guards its index calls (`catch error:badarg`), so it survives and keeps its routing rows and
  `pg` groups, logs one warning, and every heartbeat on that node is rejected as `registry_unavailable`
  until the gateway is restarted (covered by a unit test that deletes the table inside the registry; a
  real hot code load was not run). `/readyz` reports `sessions_index` and answers 503 while the table is
  missing. `yuzu_gw_sessions` is a protected table written only by the registry process.
- **Limits.** `Subscribe` admission is unchanged by this change. Some log lines still include session
  ids; two gateway info lines no longer do. The node-local rule also applies to a multi-node gateway: one
  agent's `Heartbeat` must reach the node that holds its `Subscribe` stream (per-connection sticky L4,
  no per-RPC balancing). Planned agent-side endpoint failover (WS-13) must keep one channel per agent to
  one node for the life of a session; a failover that re-registers on a new channel mints a new session and
  is compatible. A future heartbeat-forwarding slice cannot reuse the connection pid as its key, because a pid
  is meaningful only on the node that owns the connection.

**Update (2026-10-04, #1197 - the gateway now consumes the unknown-session verdict).** The
gateway reads `unknown_session_ids` and `unknown_session_ids_truncated` from every successful
`BatchHeartbeatResponse` and replays exactly the sessions it still holds through the existing
registration-replay drip. The 2026-10-01 update above describes the state before this change (the
consumer was pending) and is left as written; the wire is unchanged and no server code changes. The
"known limitation under Server-Side Setup" cited in the #10 correlation bullet earlier in this section is
likewise superseded: that gateway manual note is replaced by "What happens when the server restarts", and on
one core replica a server-only restart now recovers through the replay described here.
- **Mechanism.** `yuzu_gw_heartbeat_buffer` validates the listed ids (non-empty binaries of at most 64
  bytes, de-duplicated, at most 4096), counts what it drops as malformed, and casts the rest to
  `yuzu_gw_upstream:replay_sessions/1`. A flush never feeds the circuit breaker; the only coupling is that
  one cast. The upstream client resolves the ids against this node's registry and queues one pending
  entry per agent, subject to a per-session guard window (`registration_replay_session_guard_ms`, default
  10000, valid 0..3600000) and a queue cap (`registration_replay_queue_max`, default 10000, valid
  1..1000000); both are application-env keys read at start, an invalid value warns and falls back to the
  default, and so does an invalid `registration_replay_spacing_ms` (default 20, valid 0..60000) or
  `heartbeat_batch_interval_ms` (default 1000, valid 100..60000). The buffer also skips the cast while the
  upstream client's mailbox holds more than 100 messages, and counts those ids as `queue_full` (so that
  reason means a full replay queue or an upstream message backlog); the sessions are listed again by later
  heartbeats (INFERRED). The truncated-verdict WARN is logged at most once per 60 s per heartbeat buffer process (the limit
  resets when that process restarts), with a `suppressed N` count; the counter still counts every occurrence. The queue cap bounds only verdict appends: the snapshot a breaker recovery seeds is not
  capped (bounded by the local agent count, as before), and while a snapshot of 10000 or more agents
  drains, every verdict id for an agent not already queued counts as `queue_full`. A verdict that
  arrives while the breaker is `open` is dropped and counted; one that arrives `half_open` is queued and
  its first replay RPC is the probe. A replay the server answers with `accepted=false` (for example an
  admin-denied or not yet approved enrollment; reached only when the agent is not already approved in the
  enrollment store) makes the gateway disconnect that agent process, with no re-announce, so the agent
  registers again by itself through the gateway and follows its own outcome. That disconnect has the shape
  tracked in #4629 (no session-match guard). The `accepted=false` disconnect is a new branch of this change.
  On `dev` the replay's `{ok, Response}` arm in `yuzu_gw_upstream.erl` has no `accepted` check (the only
  disconnect there is the superseded `FAILED_PRECONDITION` arm), so an `accepted=false` answer took the adopt
  arm, re-announced, and the server then refused the announcement as an unknown session (INFERRED from the
  code, not run): the agent stayed stranded without a signal. The disconnect makes the strand visible and
  lets the agent follow its own registration path. Released agents that wedge after any disconnect still
  need the agent service restarted until a release containing #5183 ships.
- **Replay failures feed the shared breaker (INFERRED from `yuzu_gw_upstream.erl`; historical, as of this 2026-10-04 update: the breaker has been per endpoint since PR #10090, see 7g consequence item 2).** A flush never feeds
  the circuit breaker, but a failed replay `ProxyRegister` does, like any other `ProxyRegister` (a server
  answer of superseded or `accepted=false` counts as a success). The breaker policy is unchanged; verdict
  replays are a new source of failures that count. With the default threshold of 5 and 20 ms spacing, a
  failing server can open the breaker within about 100 ms plus the RPC time of five calls. An open breaker
  gates `ProxyRegister` and `ProxyInventory`, drops stream-status notifications and makes the whole
  `/readyz` answer 503 (its `circuit_breaker` check is false), which can take the node out of rotation for a
  load balancer that probes `/readyz` (INFERRED from `yuzu_gw_health.erl`).
- **Replaying a session the server already knows is not free (INFERRED from the code).** The server's
  ADOPT called `register_agent` for every replayed session (since #5649 a replay of a held live session is a no-op: §7g Update 2026-12-02), so a session it already held was re-installed as
  a fresh `AgentSession`: the agent loses its dispatch placement until its re-sent CONNECTED lands (the
  `BatchHeartbeatResponse` comment in `gateway.proto` says the same), and the agent's device tokens are
  revoked when a prior session exists and a device-token store is wired. No device-token store is wired in
  the production server today (`set_device_token_store` has no production caller), so that revoke is
  dormant until one is. Two cases replay a known session: (i) a verdict computed before a replay landed
  arrives after it (the guard stamp is taken when the replay is sent, and a stale verdict can arrive up to the 5 s flush
  deadline, the upstream client's default per-call timeout (5000 ms; it was the vendored grpcbox client's default, and `yuzu_grpc_client`'s since 2026-10-11), plus the replay RPC time later, so do not set
  `registration_replay_session_guard_ms` below 5000 plus the expected replay RPC time; the default 10000 is
  safe, INFERRED); (ii) a double replay: a
  verdict replay runs first (no prior session, nothing revoked) and a later full breaker-recovery replay
  re-proxies the same sessions (a prior session now exists; the breaker-seeded snapshot is not filtered by
  the guard). Neither was observed on the rig. An idempotent ADOPT is tracked in #5244.
- **Two keys, two decisions.** The verdict is enqueued by SESSION: the server names sessions, and
  `yuzu_gw_registry:entries_for_sessions/1` resolves each id through the node-local session index from
  the 2026-10-02 update, then reads the agent row once and requires it to agree with the index (same
  pid, same session). The drip pops by AGENT: `lookup_local_session/1` re-checks liveness immediately
  before each send, so an agent that left or re-registered under another session while queued is
  skipped. The replay path never writes the session index (`yuzu_gw_sessions` is a protected table written only by
  the registry process: an entry is inserted by a registration through `register_agent/7` (the shorter
  forms delegate to it), and removed by the cleanup of a superseded registration of the same agent, by
  `deregister_agent/1`, by the fenced `deregister_agent/3` and when the monitored agent process goes down);
  `entries_for_sessions/1` is read-only.
- **Multi-replica statement (read from the code; no multi-replica run exists, so this is inferred).**
  The verdict/replay reconcile is correct and bounded on one core replica. On several replicas it
  converges in one round only if a gateway's `BatchHeartbeat`, replay `ProxyRegister` and reannounce
  `NotifyStreamStatus` reach the SAME replica during the reconcile. The shipped gateway did this per
  connection (one grpcbox channel, one endpoint, one HTTP/2 connection) through an L4 VIP. Since
  2026-10-11 the upstream client is `yuzu_grpc_client` over gun, whose channel opens `pool_size`
  connections per endpoint and sends each call on the next live one, round-robin. The default
  `pool_size` is 1, so this property is unchanged from grpcbox; **with `pool_size` above 1,
  through an L4 VIP the connections can land on different replicas and it no longer holds** (read
  from the code; no multi-replica run exists).
  A multi-endpoint node list (the channel round-robins per call; grpcbox did per RPC) or an L7
  per-RPC balancer breaks it: the
  lacking replica keeps listing the session, an arbitrary replica receives each replay, a replica that
  already holds the session re-installs it (placement wiped until its own reannounce lands on it), and
  the lacking replica learns the session only when a replay happens to land there. Convergence is then
  probabilistic, not bounded; the per-session guard limits how often a verdict can queue the same session
  again (not within the guard window, 10 s by default, after its last replay was sent; INFERRED from
  `enqueue_sessions`) and the drip paces the sends (20 ms spacing by default), but neither bounds the number
  of rounds, and the guard does not filter the breaker-seeded snapshot. Signature:
  `yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}` not decaying on
  some replica after both sides are upgraded, with
  `yuzu_gw_registration_replay_triggered_total{trigger="heartbeat"}` rising (it counts verdicts that queued
  at least one agent, so at most once per flush; INFERRED). The
  durable cross-replica session lookup (WS-5, `#4246` #3) was the intended fix (it landed as §7f and is not sufficient on its own: see §7g item 3 and #5649); the safe-to-scale
  gate still forbids a second replica.
- **Observed on a local rig, not reproducible from the repository (one real agent, one core replica,
  debug builds).** After a server-only restart the replay came on the first agent heartbeat after the
  server was healthy again (17.5 s in the 10 s outage runs, with the same session id and no agent
  reconnect), and again 17.1 s after restart on a rig with gateway-to-server mutual TLS and
  agent-to-gateway one-way TLS (web UI over plain HTTP; HTTPS on the web UI was not tested). After a 300 s
  outage that had opened the gateway circuit breaker, recovery took 58 s: the first two verdicts were
  dropped as `circuit_open`, and the replay ran once the breaker went half open (T0 + 54 s on the rig; INFERRED from the code:
  the same transition recovered the gateway before this change, so a breaker-opening outage is bounded by
  the breaker's remaining backoff, capped at 300 s, plus a heartbeat interval and a flush). With the breaker
  never opened, the replay came 4.2 s after the server was healthy. A later rig run with 10 and 30 agents
  behind one gateway saw the breaker open 72 s and 40 s into a 302 s and a 152 s outage, every verdict dropped
  as `circuit_open` until the probe, and recovery through the breaker's own replay (`trigger="breaker"`) after
  the probe at T0 + 84.5 s and T0 + 49.1 s (all agents online at T0 + 85.2 s and T0 + 50.4 s; backoff steps up
  to 160 s observed, the 300 s cap not). Not tested: 100 or more
  agents, scale, HA or several replicas, notify pressure, agents started with `--no-auto-update`, the `queue_full` and
  `malformed` verdict reasons from a real server (injected verdicts only), a double replay, a verdict that arrives after a replay it predates, the
  registry-unavailable abort, an `accepted=false` answer and a failing server feeding the breaker during a
  drip (the same list as "Observed on a rig" in the gateway manual).
- **Observed: a stuck heartbeat batch, and the buffer change that closes it (post-change rig run
  observed).** OBSERVED on a rig with an agent that had the Echo plugin, before this change: such an
  agent's heartbeat can carry a `fleet_snapshot_json` of 200 to 800 KB (a busy rig host), and the gateway
  heartbeat buffer retained heartbeats on a failed flush capped by count only (10000). In an unplanned
  15.6 minute server outage and in a 300 s outage (run E2a) the retained batch exceeded the server's gRPC
  receive limit of 4194304 bytes (24805137 bytes in the first), every `BatchHeartbeat` failed with
  `Received message larger than max` and none ever drained, so there was no verdict and no replay until the
  gateway was restarted (in E2a `agents.online` stayed 0 for the whole observation and the route row was
  tombstoned). This is existing buffer behaviour, not introduced by the replay, and it disabled the recovery
  this section describes; the earlier rig runs used an agent without the Echo plugin and did not meet it.
  The change: the buffer keeps one entry per session (a newer heartbeat replaces the fields of the older
  one, except that the newest non-empty `fleet_snapshot_json` is kept, because the agent sends a snapshot
  only when it has a new one); a flush is split into chunks of at most about 3 MiB (estimated), oldest
  first, the verdict of each successful chunk is consumed, and a failed chunk and the unsent ones stay
  buffered; the retained buffer has a byte cap (`max_heartbeat_buffer_bytes`, default 64 MiB, valid
  1048576..1073741824, otherwise the default with a WARN naming the key), over which snapshots are dropped
  oldest first and then whole sessions oldest first; a single heartbeat over 3 MiB is sent without its
  snapshot; and `max_heartbeat_buffer` now counts sessions, dropping a heartbeat of a new session when full.
  New counters: `yuzu_gw_heartbeat_buffer_dropped_total{reason}` (`buffer_full`, `snapshot_oversize`,
  `snapshot_evicted`, and the later `heartbeat_oversize`, `heartbeat_invalid`, `chunk_rejected`) and
  `yuzu_gw_heartbeat_coalesced_total`. A later review round added bounded handling for a heartbeat that cannot be
  sent as it is: one still over the chunk limit without its snapshot (or with more than 512 status tags, or with
  one tag key or value over about 64 KiB or more than about 256 KiB of tag bytes in total, a size
  check made before any UTF-8 repair so the repair cost stays bounded) is
  kept without its status tags, one with invalid UTF-8 in a status tag is kept with the bytes replaced, and
  one rejected by the server with a non-transient status is dropped, so that none of them blocks newer
  heartbeats or stops a session's lease renewal; the same round added a flush of at most 8 chunks per
  cycle; transient failures still keep heartbeats buffered (probed against a fake server, not rig-run).
  A per-connection cap on agent sessions (`max_sessions_per_connection`, default 8, valid 1 to 1000, read
  once when the registry starts; a refused `Register` is answered `UNAVAILABLE` (14), a refused `Subscribe`
  ends the stream (status 2 today, see the gateway manual's Known limits), and both are counted
  in `yuzu_gw_session_limit_rejected_total`) keeps one connection from pushing other agents' snapshots out
  of a full buffer (probed against a fake upstream, not rig-run). It counts session rows, pending plus
  live: each unexpired reservation row is one slot, including the registering agent's own in-flight
  reservations; another agent's live row counts one, and another agent's committed pending row counts one
  only if that agent has no reservation in flight; the registering agent's own live row and committed
  pending row never count (a commit supersedes them), and the `Subscribe` path leaves out all of the
  agent's own rows. A connection therefore holds at most the cap of counted slots plus the registering
  agent's own live row and committed pending row (stored rows can briefly exceed that by the committed
  pending row of an agent with a retry in flight, which its commit removes). A repeated `Register` of the same
  agent id on the same connection supersedes that agent's older committed pending rows; and the slot is reserved
  atomically when a `Register` is admitted, before it is proxied to the server, so concurrent Registers on
  one connection, with one agent id or several, admit at most the cap and nothing beyond it is proxied (the
  reservation is released if the proxied `Register` fails or is not accepted, and by the pending time to live
  otherwise). An adversarial review by two external models found that an earlier form of the count left out
  the registering agent's own reservations, so concurrent Registers carrying one id were all proxied; both
  reproduced it with probes (20 of 20 and 300 of 300 at cap 8, not rig runs), and it is fixed. The rows of a
  connection that closed stay takeable for a grace (`dead_connection_grace_ms`, default 15000, valid 0 to
  120000, read once when the registry starts) so that a `Subscribe` on a reconnected channel can still take a
  pending session, and the rows its per-connection index names are deleted after it, by key and not by a table scan; a row stored and not yet committed is in no index and stays until its own commit or the pending time to live sweep removes it. A `Register` that a newer `Register` of the same agent id on the connection supersedes is answered `UNAVAILABLE` (it used to be `INTERNAL`, `registry_unavailable`, which stays for a registry that cannot be reached) (checked by eunit, dialyzer and scratch probes, not rig-run). Two review
  probes against the real application and a fake upstream (not rig runs) found that an earlier form let the
  same agent id store unlimited pending sessions and let a concurrent burst pass the pre-check and be
  proxied upstream; both are fixed. Consequences: the server's
  `yuzu_heartbeats_received_total{via="gateway"}` under-counts while a backlog is coalesced, and an agent's
  topology snapshot can be one agent snapshot cycle older after an eviction. The server's 4 MiB receive
  limit is unchanged and not raised. The post-change rig run (`990e57e48`, 1 to 30 agents, plaintext, debug builds) recovered where the old gateway did not; see the evidence record. A third rig pass (G1 to G5, build `f3e9d52a4`) recovered the same way; the heartbeat screening that keeps a session's lease renewing, the router timeout clamp and the session cap are not in that build, rig passes 4 (`ab01f4f2f`) and 5 (`e3cf6b38a`) ran later builds, and rig pass 6 (`c518edd93`) ran the nodelay change and server restarts at 1000 and 2000 simulated agents (the four review fix commits after it are in no rig build). Not tested and known limits: 100 or more real agents and a backlog that reaches the default byte cap; the
  agent's snapshot size is not bounded here (the agent proto comment says 5 to 20 KB, 200 to 800 KB was
  observed, the server accepts up to 2 MiB) and is a follow-up for the agent side; the server does not
  configure its maximum receive size explicitly, so the chunk size relies on the library default (INFERRED
  from the code, not run); `flush_sync`'s 5 s shutdown wait may be exceeded by a multi-chunk shutdown flush
  (INFERRED from the code, not run). Evidence record: `docs/security-reviews/gateway-heartbeat-verdict-replay-2026-10-04.md`.
- **Known limit (observed, not fixed here).** A route row the server's lease reaper tombstones while the
  server stays up (observed after a 6.9 minute gateway-to-server partition) is not repaired: the verdict
  is computed from the server's in-memory session map, which still holds the session (INFERRED from
  `gateway_service_impl.cpp`), so no verdict and no replay follow. Commands kept working in the observed
  run, and with one replica dispatch uses the in-memory map (INFERRED), so this is a gap for HA and
  multi-replica routing, not for one replica. This is not fixed here. The observed run had no breaker transition and no replay, so an earlier
  breaker-recovery full replay could not have repaired it, and the row is not caused by this change; the
  next entry narrows an incidental repair path that exists only when a breaker transition happens to
  coincide with a tombstoned row. It is related to #4627. Signal: a repeating `renew_leases` shortfall
  warning on the server with no `Registration replay` line on the gateway after the partition heals. The
  recovery action for that row is NOT tested (restarting the gateway or the agent was not tried).
- **Known limit (INFERRED from the code, not observed).** While a verdict-seeded (targeted) drip is queued, a
  breaker-recovery full replay trigger is dropped (the existing in-flight rule), and a targeted replay that is
  the half open probe closes the breaker without seeding a full replay (`record_result_no_replay` discards
  it; unit test `breaker_replay_during_targeted_drip_is_dropped`). The server lists only sessions missing
  from its in-memory map, so a session it still knows whose durable route row was tombstoned is not repaired
  by a verdict. A breaker-recovery full replay was an incidental repair path for such a row, existing only
  when a breaker transition happens to coincide with a tombstoned row, and this change narrows it; it was
  not observed to repair the row of the entry above, and that row is not caused by this change. The limit
  stands: the row waits for the agent's own reconnect. Tracked as a follow-up (no issue yet), together with
  the entry above.
- **Planned follow-ups (tracked as follow-ups, in this order; (ii) is now #5380).** (i) A bounded pending
  queue for dropped notifications, a gateway-only change. (ii) A server-side re-arm of a tombstoned route
  row when a lease renewal comes up short, with a new advisory list that the gateway answers by
  re-announcing; this needs a protocol change and is planned to land before the safe-to-scale gate (tracked as #5380).
  (iii) A session-match guard and a refusal counter for the `accepted=false` disconnect.
- **Upgrade day.** The server is upgraded first, so the server restart that ships this fix meets the old
  gateway and agents behind it can read offline (observed on one rig after a SIGKILL restart; a graceful
  upgrade restart was not tested); restart the gateway after upgrading it. A gateway restart disconnects
  every agent that node holds, and in a graceful gateway restart test released v0.13.0 and v0.14.0-rc6 agents
  with default settings stayed wedged and v0.12.0 never re-registered (bug #2182, fixed by #5183, in no
  release tag yet), while a build with the fix re-registered in 11 to 12 s. Upgrade agents to a build that
  includes #5183 before the gateway restart where available, or expect to restart the agent service on the
  released agents behind it. Whether restarting only the gateway recovers agents stranded by an earlier
  server restart was NOT tested; INFERRED from the code that a reconnecting agent is accepted by the
  running server, which holds only for an agent build that re-registers by itself.
- **Known limit (crash report, narrowed not closed).** Three gateway processes hold or are sent a
  registration request: the upstream client (each queued agent's request, and one in flight), the per-agent
  process (its own agent's request) and the routing registry (the request in its `register` call, kept in an
  ETS table). Three layers now cover those three processes. Their `format_status` callbacks redact the
  stored request (for the upstream client also the queue, the recent-replay stamps, the last message, the
  reason and the debug log; for the registry the request inside the `register` message). A request no longer
  leaves through an exit reason: an exception inside the upstream client's own RPC calls is caught and
  counted as a failed RPC, and the three caller side call sites that carry a request, namely
  `yuzu_gw_upstream:proxy_register/1`, `proxy_inventory/1` and `yuzu_gw_registry:register_agent/7`, go
  through one wrapper (`yuzu_gw_safe_call`) that catches an exit of the call (a crash, the call timeout, or
  the process not running during a restart). The callers get `{error, upstream_unavailable}` or
  `{error, registry_unavailable}`; the exit reason is never logged or returned, and one warning per second
  per called process names only the class (`noproc`, `timeout` or `other`). The Register handler answers
  `INTERNAL` for any `{error, _}` of the upstream call (as it does for `circuit_open`; a registration
  refused by the per-connection session cap is `UNAVAILABLE`; a refused `Subscribe` ends its stream) and the agent retries on any non-OK status
  (read in `yuzu_gw_agent_service.erl` and `agents/core/src/agent.cpp`, not run). A failed registry call in
  the per-agent process's init used to exit with a reason that embedded the request, which the Subscribe
  handler logged (INFERRED from the code, not run); that init now stops with the fixed reason
  `registry_unavailable`. The application env key `upstream_call_timeout_ms` (default 30000) sets the call
  timeout of the first two sites. A logger primary filter, `yuzu_gw_crash_redact`, installed when the
  application starts, covers the processes `yuzu_gw_upstream`, `yuzu_gw_agent`, `yuzu_gw_registry`,
  `yuzu_gw_router` and `yuzu_gw_heartbeat_buffer` (the last two hold command parameters and fleet status
  tags, not registration requests), each matched by its registered name or by having been started by that
  module's `init/1`: it rewrites the
  `proc_lib` crash report (the mailbox and the process dictionary become counts, the exception keeps no
  argument lists), the `gen_server` terminate report (upstream client and registry), the `gen_statem`
  terminate report (per-agent process) and the supervisor reports that carry a reason. The filter and the
  `format_status` callbacks are verified by unit tests on the real processes, not on a rig; the exit-reason
  leak and the per-agent crash report were OBSERVED by a security reviewer running the real application
  before this layer existed. The residual is: use of the modules outside the application (no filter is
  installed there); a report shape the filter does not recognise; hot-loading the code into a running node
  (hot code upgrade is not a supported gateway deployment path: the appup in the repository is an old
  skeleton, no relup is built, and the runbook says to restart; INFERRED from a search of the repository);
  and any other process that holds a registration request, since only the three processes that hold one
  were checked and others (the gRPC handler processes) have not been audited.
  In those cases a crash report can still print the token, certificate or CSR of a request. Operator
  guidance (treat crash reports as sensitive; the `chars_limit` and `depth` logger options remain as defence
  in depth) and the shipped logger settings are in `docs/user-manual/gateway.md`, Known limits.
- **What it does not promise.** Fleet completion inside a route lease (the drip period is the
  ProxyRegister RPC time plus the spacing, so the time to drain scales with the number of agents), and
  dispatch reachability after the session is adopted (placement converges when the agent's re-sent
  CONNECTED is delivered; a rise in `yuzu_gw_upstream_notify_dropped_total` marks agents that stay
  acknowledged but unreachable until their next reconnect; the series has no agent label, and the in-flight
  notification limit behind it is tracked in #4632). The operator runbook and the load table are in
  `docs/user-manual/gateway.md`, "What happens when the server restarts". The evidence record (run table,
  test results, mutation summary, ledger obligations and their status, not-tested list) is
  `docs/security-reviews/gateway-heartbeat-verdict-replay-2026-10-04.md`.
- **Registration rate per gateway (observed on a rig, commit `71ee2b02f`).** Every `ProxyRegister` runs one at a
  time inside the single `yuzu_gw_upstream` process, and without `TCP_NODELAY` on the gateway-to-server socket each
  call took about 41 to 43 ms, so one stock gateway registered about 24 agents per second and a burst of more than
  about 700 agents could not finish inside the agents' 30 s `Register` deadline (1000 agents: 703 registered). The
  gateway now sets `TCP_NODELAY` on that one upstream channel by default (`upstream_tcp_nodelay`, `sys.config` only; since 2026-10-11 applied to each connection's socket by the gun-based client instead of by restarting the grpcbox channel);
  running the proxy RPC outside the process, shedding requests whose caller is gone and a shorter upstream deadline
  are planned follow-ups with no issue numbers yet. Rig pass 6 (`c518edd93`, simulated agents, loopback) registered 1000, 2000 and 5000 agents in 1.89 s, 4.16 s and 12.08 s with the shipped setting. Detail:
  `docs/user-manual/gateway.md`, "Registration rate per gateway".

**Update (2026-10-06, #4632 - the gateway holds stream-status notifications instead of dropping them).**
`yuzu_gw_upstream` no longer drops a `CONNECTED` or `DISCONNECTED` notification when 10 are already in
flight or the circuit breaker is not closed. It holds it in a bounded, memory-only store keyed by
`{agent, session, stream home}` (a newer event for a held key replaces the held one and keeps its place, except that a newer event for the
half open probe's own key is held at the tail and supersedes the probe's older event if the probe fails;
`notify_pending_max`, default 10000, caps the keys) and sends the held entries first in first out, at most 10 at a time. The
earlier text of this section is left as written; the points below say what it no longer describes.
- **Emission is at most once per session; delivery is not.** The "AT MOST ONE `CONNECTED(S)` and one
  `DISCONNECTED(S)` per session" statement in the 4.4 status paragraph above describes what
  `yuzu_gw_agent` emits. While the breaker is half open exactly one held notification is sent as the probe
  and a probe that times out may already have reached the server, so it is sent again after it goes back to
  the head: probe delivery is at least once (OBSERVED on a rig: one `DISCONNECTED` reached the server 3 times
  after two timed-out probes and 6 times after five; one `CONNECTED` used as the probe, twice; the server
  handled every copy without error).
- **Retired clause.** "a `DISCONNECTED(S)` that `yuzu_gw_upstream` drops (circuit-open, or the
  `MAX_NOTIFY_INFLIGHT` inflight cap) leaves it to lease-expiry + the stale-lease reaper", and the #1197
  update's statement that an open breaker "drops stream-status notifications", no longer hold: such a
  notification is held and delivered when the probe succeeds. What is still lost is a notification for a
  new key when the store is full (counted as `yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}`),
  one whose worker failed after taking it (not counted, not retried), a held probe that is evicted because it cannot
  be encoded or is retired by a server status that means the request itself was wrong (a WARN is logged; see
  the Known limits in `docs/user-manual/gateway.md`), and everything held when the upstream client process or the
  gateway stops (the store is volatile). A lost `DISCONNECTED` still leaves the agent
  listed as online in the server's registry and its route row routable until the lease expires, as before.
- **Superseded pointer.** "The in-flight notification limit behind it is tracked in #4632" (the "What it does
  not promise" bullet above) is closed by this change; the series still has no agent label and an agent
  whose `CONNECTED` was lost at the cap still stays acknowledged but unreachable until its next reconnect.
- **New invariant.** The head held notification is the breaker probe, so a notification that fails
  deterministically on its own payload would block the queue and keep the breaker cycling against a healthy
  server. Fields that an agent controls are therefore sanitised at admission; the agent-supplied peer address
  is the only one today (found in review: a value that is not valid UTF-8 cannot be encoded).
- **Narrowed by the Gate 8 re-review (same update).** The invariant above is now enforced at one more layer:
  a failure of the gateway's own request encoder (the request never left the gateway) is a local error that
  feeds the breaker neither as a success nor as a failure, and a held notification whose probe ends that way is
  evicted with a warning and the next head is probed at once, so such a notification no longer blocks the queue.
  A server answer, a transport error and a killed probe worker still count as before. `cluster_id` is converted
  with the unicode conversion and the gateway refuses to start when it cannot be represented. The peer address
  stays sanitised so its notification is sent instead of evicted. Details: Known limits in
  `docs/user-manual/gateway.md` and the evidence record.
- **Narrowed again by the second re-review (2026-10-06, fix round 3).** The invariant now also covers a
  server status that means the request itself was wrong. The gateway refuses an agent id outside 1 to
  256 bytes at the edge (the same bound the server applies) before any upstream call, and server statuses
  such as `INVALID_ARGUMENT` no longer count as breaker failures, so a registration the server refuses cannot
  move the breaker; statuses that mean an unhealthy or unusable upstream still count. The `cluster_id`
  environment text is interpreted in the VM's native name encoding (latin1 in the shipped images), because
  the round above had assumed Unicode code points; the refusal to start for an unrepresentable value is
  unchanged. Details: Known limits in `docs/user-manual/gateway.md` and the evidence record.
- **Residuals** are the ones listed under Known limits in `docs/user-manual/gateway.md`, among them: a probe
  success proves only the notification path, not registration; the synchronous RPCs still run inside the one
  upstream process, so casts queue in its mailbox while one runs; retry or breaker feedback for an ordinary
  notification worker that fails was a follow-up (since done in #5695: a failed send is held again and
  retried, and counts against the breaker while it is closed).
The measured evidence (rig runs against the previous build and with TLS, the governance run and the
adversarial review) is `docs/security-reviews/gateway-notify-pending-store-2026-10-05.md`.

### 7d. Cross-cluster gateway fan-out — "rest of 4.3" (WS-4, 2026-09-21)

**Status: CLOSED.** The last named WS-4 4.3 gap: 4.3a (§ above) built INTRA-cluster routing (agent on a
different node within one Erlang mesh); this closes the CROSS-cluster case §7's model requires —
multiple independently-meshed gateway clusters, one per trust zone/region, never merged into one mesh
(Erlang distribution must never span a DMZ/WAN). Core dialed exactly one gateway mgmt endpoint
(`gw_mgmt_stub_`, one CLI flag) for every command regardless of which cluster the target agent was
actually behind; `GatewayPendingCmd::cluster_id` was added in 4.2b Task C specifically "carried
through for 4.3, inert until then."

**Scope: core-side (C++), plus one small, required Erlang fix.** The gateway's own intra-cluster
fan-out (4.3a's `pg`-group routing) already handles "every agent in this cluster" correctly and needed
no change for cross-cluster dispatch itself — the job is entirely "core picks the right cluster to
dial." The one Erlang change (below) is a response-correlation fix a pre-implementation Fable
adversarial review surfaced, not a routing change.

**What shipped:**
- **`AgentSession` gains `cluster_id`**, published by `set_gateway_route` in the SAME call, under the
  SAME `stream_mu` lock as `gateway_node`/capabilities/`stream_home_id` (mirrors `#4324`'s own
  addition of `stream_home_id` to this call). Previously only the 4.2b directory-fallback path
  (`send_via_directory`, fired only on a local-registry miss) carried a `cluster_id` onto
  `GatewayPendingCmd`; the far more common `send_to`/`send_to_all` gateway-session path (fired whenever
  the agent IS known locally) always left it `nullopt`. Without this, most gateway dispatches in a
  multi-cluster deployment would still silently target whatever the "default" cluster happened to be.
- **`GatewayMgmtStubPool`** (`gateway_mgmt_stub_pool.hpp`) — an EAGER, immutable map of
  `ManagementService::Stub`s, one per configured cluster, built once at server construction (replacing
  the pre-4.3 single `gw_mgmt_channel_`/`gw_mgmt_stub_` pair). `grpc::CreateChannel` is itself
  lazy-connecting, so eager construction costs nothing and needs no lock on the dispatch hot path. One
  shared credentials object is reused across every cluster's channel — the mgmt-plane peer pin (#1422)
  lives per-cluster on the GATEWAY side, not something core varies its own identity for.
- **Resolution rule — two modes, not a uniform "empty means default, non-empty unmapped means drop."**
  The latter (the plan's original design) would have been a BREAKING CHANGE on upgrade: every existing
  gateway build announces a non-empty `cluster_id` (`YUZU_GW_CLUSTER_ID`, defaulting to the literal
  `"default"` when unset, `yuzu_gw_upstream.erl`), never an empty string. Corrected rule:
  **single-cluster mode** (`--gateway-cluster-addr` unset, the default) ignores whatever `cluster_id` a
  command carries entirely and always resolves to `gateway_command_address` — byte-for-byte the pre-4.3
  behavior, zero migration required. **Multi-cluster mode** (the flag IS configured) auto-aliases the
  key `"default"` to `gateway_command_address` (if set and not already an explicit key) and resolves
  every `cluster_id` against the configured map; an unmapped id is a real config defect (dropped,
  logged, counted `status="unknown_cluster"`), never a silent fallback to the wrong cluster. A
  CONNECTED-time early warning fires once per unmapped id in multi-cluster mode, before the first drop.
- **Config:** `--gateway-cluster-addr cluster_id=host:port` (repeatable/comma-separated,
  `YUZU_GATEWAY_CLUSTER_ADDR`), parsed by a pure `parse_gateway_cluster_addrs` helper and validated
  BEFORE `Server::create()` — a malformed/duplicate entry is a CLI exit, not a lenient boot-time
  warning (unlike `--trusted-nat-cidr`'s own lenient-parse precedent — this is a routing-correctness
  input, not an advisory allowlist).
- **Response-agent guard — closes ONE forgery shape, not cross-trust-zone forgery in general (post-
  governance Fable review, pre-push, caught a false-assurance doc claim in this bullet's original
  wording).** `forward_gateway_pending` sends exactly one `agent_id` per request but previously applied
  `resp.agent_id()` from the wire with no check against the request's own target. Single-cluster, this
  already let a compromised gateway forge a response for any agent it named. Now refused and counted
  (`status="agent_mismatch"`) rather than applied — but this ONLY catches "cluster Y answers as agent B
  while core is dialing it for agent A." It does NOT catch, and this slice does NOT close, the more
  severe shape: **cluster Y first CLAIMS agent A's own identity, then legitimately answers commands core
  sends for A** — at which point `resp.agent_id()` genuinely matches and the guard never fires.
  `ProxyRegister` (`gateway_service_impl.cpp`'s "Fast path: agent already enrolled from a prior
  connection") re-registers ANY already-approved `agent_id` with no per-agent secret — the enrollment
  token is checked only on a NOT-yet-approved agent — and `register_fresh`'s guarded upsert mints a
  NEWER epoch for the claimant, so the real agent's later `announce_connected` LOSES the race and is the
  one that gets treated as stale. `NotifyStreamStatus.cluster_id` is gateway-asserted with nothing
  binding it to the peer's identity, and it is the sole input to `GatewayMgmtStubPool::resolve()`. Net:
  pre-4.3, a session hijack by a rogue gateway was at worst a DoS (every command still went to the one
  configured address, so a hijacked-but-wrong-cluster agent just got `not_connected`). Post-4.3, in
  MULTI-CLUSTER MODE ONLY, the SAME pre-existing weakness upgrades to command-payload interception
  (instruction parameters, secrets) and forged terminal results for an agent nominally in a different
  trust zone — because core now genuinely dials the claimant's own cluster. **Multi-cluster mode does
  NOT yet provide trust-zone isolation** — do not describe it that way to an operator, and do not treat
  this guard as the security boundary between clusters; it is a narrow, correct check on a narrower
  claim than "cross-trust-zone forgery." Tracked as `#4669` (agent↔cluster affinity in
  `GatewayRouteStore` + per-cluster peer-identity binding at the gateway-upstream listener) — not
  blocking this slice per the reviewing pass's own recommendation (multi-cluster mode is opt-in with no
  production deployments today), but must close before multi-cluster mode is presented as providing
  trust-zone isolation.

  *Update (2026-10-30): affinity is dropped by ADR-0074 conflict 1 (see section 7h); the route-claim gap is an accepted risk until ADR-0074's wave 2.*

  **Update (#4669, CLOSED via mitigation 1 — agent↔cluster affinity, NOT mitigation 2):**
  `agent_routes` gains a STICKY `home_cluster_id` column (migration v4), separate from the EPHEMERAL
  `cluster_id`/`gateway_node` that `register_fresh` NULLs on every fresh registration — `register_fresh`,
  `deregister`, and an ordinary reap-clean tombstone all leave `home_cluster_id` alone. `announce_connected`
  now enforces it: a session-matched write is ATOMICALLY refused (its own guarded UPDATE's WHERE clause,
  no read-then-write TOCTOU) when the presented `cluster_id` differs from an already-bound
  `home_cluster_id`, reporting a distinct `AnnounceResult::cluster_affinity_violation`; a NULL
  `home_cluster_id` (never bound, or legitimately cleared — see below) admits and binds on first contact
  (TOFU). `gateway_service_impl.cpp`'s `NotifyStreamStatus` CONNECTED handler adds a READ-ONLY pre-check
  (`GatewayRouteStore::has_cluster_affinity_conflict`) BEFORE `registry_.set_gateway_route` — the PRIMARY
  dispatch path's write (`AgentSession::cluster_id`, read by `send_to`/`send_to_all`) — so a definitive
  violation caught BY THE PRE-CHECK refuses the whole CONNECTED before EITHER the durable row or the
  in-memory registry is touched. **Correction (pr-rev, FortitudeEtc/Codex+Kimi, BLOCKER, 2026-09-22,
  empirically confirmed):** the pre-check is fail-OPEN on a DEGRADED read, so `set_gateway_route` can
  still run and publish BEFORE the write's own independent, atomic re-check catches a violation the
  pre-check missed — and that write-time catch, before this fix, only emitted a metric+audit, never
  rolling back the already-published in-memory entry, leaving a rogue's placement live with no
  reconciliation. Fixed: the write-time `cluster_affinity_violation` branch now calls
  `registry_.unpublish_gateway_route`, reverting exactly what this same call sequence's earlier
  `set_gateway_route` published. One compound case remains genuinely open (both the pre-check read AND
  the write degrading in the same window, so the write never reaches the violation branch at all) — see
  `gateway_service_impl.cpp`'s own comment and the `YuzuGatewayClusterAffinityCheckDegradedDuringWrite`
  alert, added to make that window observable. Closing the exact "claims agent A's own identity, then
  legitimately answers for it" shape above: a rogue's own `register_fresh` still unconditionally wins the
  epoch race (pre-existing,
  accepted DoS-shaped churn, unchanged), but its own subsequent `announce_connected`/CONNECTED can no
  longer make `cluster_id` — and therefore `GatewayMgmtStubPool::resolve()`'s dispatch target — move to
  the rogue's cluster. **Correction (pr-rev round 1, FortitudeEtc/Codex+Kimi, BLOCKER, 2026-09-22,
  empirically confirmed):** the sweep this paragraph originally described as removing affinity ("its
  tombstone-purge sweep already removes the affinity with the row") in fact let a SINGLE rogue
  `register_fresh` (which never confirms via `announce_connected`) manufacture that same purge predicate
  and force a re-home window on the real cluster — the sweep hard-deleted ANY `lease_until IS NULL` row
  past the purge age regardless of a bound `home_cluster_id`. Fixed: the tombstone-purge sweep now NEVER
  purges a row carrying a bound `home_cluster_id`, full stop; a session-bearing, never-reconfirmed row is
  instead soft-tombstoned (session/cluster/gateway_node/stream_home_id cleared, `home_cluster_id`
  PRESERVED) and an already-tombstoned affinity-bound row is left untouched indefinitely — either way it
  is PARKED, not purged, and the sentence above is corrected accordingly at item (1) below. **Correction
  (pr-rev round 2, FortitudeEtc/Codex+Kimi, CRITICAL, 2026-09-22, empirically confirmed twice
  independently):** that same round-1 soft-tombstone, by clearing the durable `session_id` while
  preserving `home_cluster_id`, reopened the ORIGINAL hijack through a different door — the rogue's
  original `ProxyRegister` already installed its session in the gateway's own in-memory state, and
  nothing invalidates that entry when its first CONNECTED is refused, so once the soft-tombstone fires
  (~300s later) the rogue simply resends CONNECTED under that same still-live session. Both affinity
  probes (`has_cluster_affinity_conflict` and `announce_connected`'s own diagnostic probe) matched only
  `session_id=$2` exactly, which a durable NULL can never satisfy, so the resend was invisible to both
  and classified as an ordinary, unaudited `session_mismatch` — the durable row was never fooled
  (`home_cluster_id` stays correct throughout), but the IN-MEMORY dispatch route (`AgentSession::cluster_id`,
  what `send_to`/`send_to_all` actually read) silently took the rogue's cluster. Fixed: both probes'
  predicates extended to `(session_id=$2 OR session_id IS NULL) AND home_cluster_id IS NOT NULL AND
  home_cluster_id <> $3` — a session-orphaned row with a bound, differing affinity is now caught by the
  pre-check itself, before anything is published, exactly like a session-matched violation always was.
  Safe for a genuine first-ever TOFU contact, which always has `home_cluster_id IS NULL` and so is
  excluded by the predicate's own `IS NOT NULL` clause regardless of session_id. The real agent's own
  later reconnect (its own fresh `register_fresh`, always eventually wins the epoch race) self-heals by
  announcing the matching cluster. Two legitimate re-home triggers, matching the issue's own design:
  (1) genuine staleness — `reap_stale_routes`' expired-lease sweep now ALSO NULLs `home_cluster_id` (>=
  the existing grace window past the lease TTL, i.e. requires the real cluster to have been genuinely
  unreachable that long, not something a rogue can force instantly); the tombstone-purge sweep, per the
  round-1 correction above, does NOT remove the affinity — it parks the row with the affinity preserved,
  so re-home via that path still requires the SAME genuine lease-expiry precondition to occur first; (2)
  `GatewayRouteStore::clear_cluster_affinity` — an explicit, unconditional, operator-invoked clear (the
  CALLER is responsible for auditing it; no REST/MCP admin route ships in this slice — tracked as
  `#4696`, which also requires the audit wiring land in the SAME diff as the route). Deliberately NOT
  gated on multi-cluster mode: `gateway_route_store_` is wired
  whenever a gateway upstream is configured at all, and a single-cluster gateway announces a STABLE
  `cluster_id` (`YUZU_GW_CLUSTER_ID`, default `"default"`) on every connection, so TOFU-bind-then-match
  costs single-cluster deployments nothing. **Scope note:** this closes the `GatewayRouteStore`-side half
  only (mitigation 1) — mitigation 2 (per-cluster peer-identity binding at the gateway-upstream listener,
  so a peer physically presenting cluster Y's certificate cannot claim agents whose home is cluster X) is
  NOT implemented; today's gateway-upstream listener still authenticates the peer as "some gateway",
  never "gateway Y specifically" (`gateway_mgmt_stub_pool.hpp`'s TRUST BOUNDARY note). **Adjacent,
  narrower pre-existing consideration this slice does NOT need to change:** `ProxyRegister`'s OTHER adopt
  path, `reclaim_tombstoned_session`, accepts ANY presented `session_id` string against a row that is
  CURRENTLY tombstoned — no secret verification, by design, for the legitimate circuit-recovery-replay-
  after-a-core-restart case. A rogue racing the narrow window right after a genuine disconnect could
  reclaim SESSION OWNERSHIP of the row with a fabricated session_id — but `reclaim_tombstoned_session`
  never touches `home_cluster_id` either, so the reclaimed row's affinity is still whatever it was bound
  to before the tombstone, and the SAME `announce_connected` guard refuses a mismatched cluster for it
  exactly as for a live row. The `#4669` affinity mitigation therefore also holds against this reclaim-
  based variant, even though `reclaim_tombstoned_session`'s own no-secret-required session adoption is a
  separate, pre-existing design choice this slice does not revisit. **Gate 4 unhappy-path refinement
  (2026-09-21, UP-3): this protection is ORIGIN-DEPENDENT, not universal.** A CLEAN `deregister` tombstone
  (an ordinary DISCONNECTED) leaves `home_cluster_id` intact — the reclaim-based variant above holds
  exactly as described, and is now regression-tested end-to-end
  (`tests/unit/server/test_gateway_route_wiring.cpp`, `[affinity]`). A `reap_stale_routes` sweep (a)
  tombstone, by contrast, ALSO NULLs `home_cluster_id` (it is the intended "genuine staleness" re-home
  trigger from this section's own design) — so a session reclaimed from a REAP-origin tombstone has NO
  bound affinity to protect, and correctly TOFU-rebinds to whichever cluster next legitimately announces
  (also regression-tested). This is not a new bypass: it is the SAME accepted re-home path #4669 already
  designs for, reached via `reclaim_tombstoned_session` rather than a fresh `register_fresh` — both require
  the identical natural-outage precondition (the real cluster genuinely unreachable for the full grace
  window), and neither is attacker-forceable on demand.
- **Metric label.** `yuzu_server_gateway_forward_total` gains a `cluster_id` label — always the
  RESOLVED config key or the fixed literal `"unknown"`, never the raw gateway-asserted wire value, even
  after the paired ingest clamp (`kMaxClusterIdLen`, mirroring `stream_home_id`'s existing bound) — a
  bounded-length but still attacker-influenced string remains a metric-cardinality risk.
- **The one Erlang fix:** `yuzu_gw_mgmt_service.erl`'s `stream_responses/3` (was `/2`) now threads the
  request's own `CommandId` through and stamps it on a `command_error`-derived response, instead of a
  hardcoded `command_id => <<>>`. A gateway-side "agent not connected on this cluster" error therefore
  now correlates to a real command (`forward_gateway_pending` counts it distinctly,
  `status="not_connected"`, rather than folding it into `"ok"` — `Finish()` still returns `OK` for a
  streamed error response). This was previously invisible end-to-end (`resolve_execution_id("")` →
  `nullopt`, no tracker terminal, an orphan response-store row) for a rare case (a genuinely
  disconnected agent); multi-cluster fan-out makes "agent not connected on the cluster core just
  dialed" the PRIMARY signal of a stale/wrong cluster resolution, so it had to be correlatable. The
  `command_error` message tuple itself is unchanged — only what `stream_responses` renders onto the
  wire — so no other sender/receiver/test needed touching.

**Found by the pre-implementation Fable adversarial review** (same pattern as `#4555` and 4.4 — a
design-review pass before any code was written): the resolution-rule upgrade-breakage above, the
response-agent-forgery gap, the metric-label cardinality risk, the pool's original lazy-cache design
being unnecessary complexity for a closed boot-time config set (switched to eager), and the `1a` Erlang
fix. All five folded into the shipped design before implementation started, rather than caught in a
later review round.

**Deliberately unchanged by this slice, closed by #4672 (§7e below):** at the time this slice merged,
`forward_gateway_pending` was fire-and-forget past `AgentRegistry::gw_pending_` for every
terminal-failure branch (`unauthenticated`, exhausted `unavailable` retries, and the new
`unknown_cluster`/`agent_mismatch` branches) — none synthesized a terminal FAILED status the tracker or
an API caller could see, only a log + counter. This slice's own text originally disclosed the gap here
without filing a tracking issue; #4672 is that issue, and §7e records how it closed.

**Remaining WS-4 gate items:** WS-5 (durable cross-replica session lookup / shared presence — this is
also what makes the 4.2b directory-fallback reader BEHAVIORALLY live, not merely wired, since only then
can a directory row outlive the writing replica's own in-memory registry).

### 7e. `forward_gateway_pending` terminal-failure resolution (#4672, 2026-09-21)

**Status: CLOSED — immediate terminal resolution; durable outbox re-drive explicitly deferred, not
silently dropped.** §7d's own text disclosed a gap without filing a tracking issue: none of
`forward_gateway_pending`'s terminal-failure branches (`unauthenticated`, exhausted `unavailable`
retries, `unknown_cluster`, and a stream that produced no legitimate response for the targeted agent —
"agent_mismatch") ever resolved the dispatching operator's `command_id`. Each logged, incremented
`yuzu_server_gateway_forward_total`, and dropped the command — the executions drawer and any API caller
polling that `command_id` saw it idle at RUNNING (or unresolved) forever.

**What shipped:** every one of those branches, plus the pre-existing (unnamed by #4672, but same shape)
`"other"` grpc-status branch, now synthesizes a terminal `FAILURE` `CommandResponse`
(`build_gateway_forward_terminal_failure`, `gateway_mgmt_stub_pool.hpp` — a pure, unit-tested builder)
and applies it through `process_gateway_response` — the SAME mechanism a real gateway response already
used on every other line of this function. This keeps command_id resolution to the ONE established
`notify_exec_tracker` terminal-write path (executions-history-ladder routed concern) rather than a
bespoke second mechanism.

**Exactly-once guard (post-Gate-2/3 correction):** the first cut of this fix scoped the double-resolve
guard to the `agent_mismatch` branch only, tracking whether a legitimate frame was applied *within a
single attempt*. Gate 2/3 governance (security-guardian HIGH, cpp-safety/cpp-expert independently
confirming) caught that this left the OTHER three synthesizing branches — `unauthenticated`, the generic
`"other"` branch, and exhausted-retries `unavailable` — able to clobber an already-applied real terminal
response with a synthetic FAILURE, either within one attempt (a legitimate frame applied, then that same
attempt's `Finish()` still reports a non-OK transport status) or across attempts (an earlier attempt
resolves the command while a later attempt independently hits a different terminal-failure branch). The
shipped guard is a single `applied_response` bool (renamed `applied_terminal`, post-pr-rev correction
below), declared ONCE before the 3-attempt retry loop (not per-attempt, not per-branch) and consulted by
ALL FIVE synthesizing call sites — `agent_mismatch`, `unauthenticated`, `"other"`, exhausted-`unavailable`,
and `unknown_cluster` — so a real TERMINAL response (a genuine terminal apply, or a repaired
`not_connected` frame, itself always FAILURE by `classify_gateway_forward_response`'s own contract) applied
at ANY point across the whole command's attempts suppresses every later synthetic write for that same
command_id.

**Second correction (pr-rev, FortitudeEtc/Codex+Kimi, BLOCKER, 2026-09-22, empirically confirmed by both
reviewers independently):** the guard above was itself over-broad through PR review — `applied_response`
was set to `true` by ANY applied frame, including a non-terminal RUNNING progress update, not only a
terminal one. A gateway streaming a single RUNNING frame, then faulting before a clean close with every
retry exhausted UNAVAILABLE, left the guard already tripped, so the exhausted-retry synthesis was
suppressed and the command_id stayed at RUNNING forever — the exact defect #4672 exists to close,
reintroduced by this guard's own predicate. Fixed: the flag (renamed `applied_terminal`) is now set only
when the applied frame's `status()` is not `RUNNING` (`is_terminal_command_status`,
`gateway_mgmt_stub_pool.hpp`, unit-tested against the full status enum). The `not_connected`-repair site is
unconditionally terminal by its classifier's own contract and needs no such check.

**Third correction (2026-11-01, #2146 batch B Gate 8):** the four per-attempt synthesizing sites above sit INSIDE the
per-command forward thread, so a command whose thread could never be started was outside every one of them. The
other two (`unknown_cluster` and the null-pool branch) resolve in the dispatching thread, before that command's own forward thread exists
(`server.cpp`'s `forward_gateway_pending`, ahead of the spawn).
`forward_gateway_pending` drains the queue and spawns one detached `std::thread` per command, and `send_to` had
already counted each queued command as sent (it returns true at the queue push), so a throwing spawn
(`std::system_error` or `bad_alloc`) unwound the loop, destroyed every not-yet-spawned drained command with no
terminal response, and left its execution row `running` with a targeted count it could never complete (the
stuck-execution sweep skips a row whose targeted count is above 0). The whole per-command body, from the first
allocating statement through the spawn, now runs as the `forward_one` lambda under `guarded_forward` (`server/core/src/gateway_forward_guard.hpp`, which also holds the reason constant and the stored detail text), so one try statement covers it: a failure resolves THAT command through
`apply_gateway_forward_terminal_failure` with the reason code `gateway_forward_spawn_failed` and the loop continues.
That resolution is best effort: the resolver allocates too, so under the same resource pressure it can fail as well;
that is logged at error level (an operator `cancel_execution` is then the only way to close the row), and an
unknown-cluster resolution that already ran is never repeated, so each later drained command gets its own spawn attempt and,
failing that, its own terminal failure. The non-throwing path is unchanged, and no `yuzu_server_gateway_forward_total`
status was added for it. The reason code is listed in `docs/user-manual/server-admin.md` beside the others.

**Deliberately still fire-and-forget in the sense §7's original design note meant (no durable outbox
re-drive), for two independent, load-bearing reasons — not silently, this time:**

1. **Granularity mismatch with WS-3 3.3's `command_outbox_store`/`command_outbox_delivery`.** That
   store's producer API (`claim_and_enqueue`) is epoch-fenced, and its one existing producer
   (`ScheduleRunner`) runs strictly inside a `FencedLeaderOnly`-gated loop (`background_jobs.hpp`) — the
   fence exists on the assumption that only a caller who has ALREADY confirmed leadership calls it.
   `forward_gateway_pending` is reachable from every replica via ordinary operator-synchronous dispatch,
   never gated on leadership, so an enqueue attempt from inside it would silently no-op on a non-leader
   replica (`LeaderElector::epoch()` returns `nullopt` there — there is no epoch to embed), producing an
   inconsistent, replica-dependent retry strictly worse than today's uniform resolution. Separately,
   `command_outbox_delivery`'s own `sent` means "the confined-dispatch resolution QUEUED the command"
   (`ConfinedDispatchOutcome::sent`), never "the gateway RPC actually completed" — reusing its generic
   `DispatchFn` re-dispatch path for a redelivery would mark the occurrence terminal in the outbox the
   instant `send_to` re-queues it into `gw_pending_`, racing and swallowing the very gateway failure a
   redelivery would exist to observe.
2. **#3279** (named in `server.cpp`, "KNOWN GAP, filed as #3279, NOT fixed here"). This function's
   detached per-command `std::thread(...).detach()` is untracked by every shutdown drain/quiesce
   mechanism this server has; its raw-pointer capture list (`svc`, `metrics`, the resolved `Stub*`) is a
   carefully-scoped, individually-justified exception to that gap, not a precedent to extend. A durable
   retry producer would need that same thread to ALSO touch `command_outbox_store_`/`leader_elector_`,
   widening #3279's reach into two more `ServerImpl`-owned stores with no existing destruction-order
   analysis covering them. #3279 is explicitly deferred to a human owner to adjudicate; widening its
   blast radius as a side effect of #4672 would be scope creep into that separately-tracked decision, not
   a fix for it.

A durable gateway-forward re-drive therefore stays a documented, scoped-out follow-up — real once #3279
gives `forward_gateway_pending` its own pooling/draining story (so a retry producer has a safe place to
touch `command_outbox_store_`), not before. Until then, §7's "stays pending... and is re-driven" design
note is accurate for the LEADER-DRIVEN background plane (schedule fires, via `route_unreadable`) and
inaccurate for the gateway-forwarding path specifically — which instead resolves terminally, immediately,
for every command that reaches the per-command retry loop below, including the previously-silent
unusable-pool short-circuit above it (now resolved through the same helper, pr-rev finding
FortitudeEtc/Codex+Kimi, SHOULD, 2026-09-22). One path remains genuinely open, not silently: a clean
`Finish()` with zero response frames never resolves (#4691, filed, not fixed here) — "every time" describes
every branch this PR's own scope covers, not that one.

### 7f. Durable cross-replica gateway session resolution (WS-5 slice 2, `#4246` item #3, 2026-10-11)

**Status: merged as PR #5694 (`eabc2b639`, 2026-10-12). THE SAFE-TO-SCALE GATE IS NOT
LIFTED** — this closes one more `#4246` gap; it does not make a second replica safe (WS-6 6.1b/6.3, WS-13
failover and rollout items, #5648 and #5649 per the gate as decided 2026-11-04 (#6920), WS-5's remaining slice-1 scope and the WS-9 scenarios are still open — see
`docs/ha-delivery-matrix.md`). Run exactly ONE server replica (§7c).

**Problem.** `GatewayUpstreamServiceImpl` resolved a gateway `session_id` to an `agent_id` only through
the per-replica in-memory `gateway_sessions_` map. A replica that did not process the agent's
`ProxyRegister` could not resolve that agent's `BatchHeartbeat` / `ProxyInventory` /
`NotifyStreamStatus` traffic and answered "unknown session" — a gateway re-register storm, dropped
inventory, and rejected stream notifications.

**Mechanism.** `GatewayRouteStore::lookup_by_sessions(span<string>)` de-duplicates the presented ids,
drops empty ids and ids longer than 64 bytes (the caller counts those as malformed), and reads
`SELECT ... WHERE session_id = ANY($1::text[]) ORDER BY agent_id` in chunks of 1,024 ids, all on one
pooled connection; it returns `store_unavailable` on degrade. **Read bound:** the 500 ms hot-path
timeout bounds only the wait to ACQUIRE that connection. A batch of n distinct ids then issues
ceil(n/1024) statements on the one lease, each bounded by the pool's `statement_timeout` (30 s by
default), with no aggregate deadline across them. The server puts no id-count cap on a batch; the
shipped gateway sends one `BatchHeartbeat` per buffer chunk (about 3 MiB) and keeps one buffered entry
per session up to `max_heartbeat_buffer` (default 10,000), so a default gateway's batch carries at most
10,000 ids, i.e. at most 10 statements. Tombstoned rows (`session_id` NULL) never match. The private
`GatewayUpstreamServiceImpl::resolve_sessions` is store-AUTHORITATIVE whenever the route store is
configured; the local `gateway_sessions_` map is only a degrade-time hint (and a lost-race fallback).
Since migration v5 (#5683, see the Update below) a non-NULL `session_id` is UNIQUE, so a match
returns at most one row; a `session_id` that still matches more than one row (only a hand-dropped
index can cause this) is REFUSED as ambiguous (desync metric `op=session_lookup`,
`outcome=ambiguous_session`) as defense in depth. A degraded read is counted under route-store failure
op `session_lookup`.

- **BatchHeartbeat** ingests and renews leases for every resolvable entry. `unknown_session_ids` lists a
  session id when the directory does not know it OR when the directory knows it but this replica holds
  no local gateway-session entry for it (a *store-only* resolution — see "Local hydration" below).
  The `renew_leases/unknown_session` desync counter moves for directory-unknown ids only; a session this replica holds with no delivery path is also listed (#5649) and is counted as `batch_heartbeat`/`replay_no_delivery_path`, not as `unknown_session`. A session
  whose read FAILED and that this replica holds no local hint for, and a session matching more than
  one row, is neither acked nor listed (the gateway does not re-register in a storm). Heartbeat
  resolution is **fail-soft**: on a degraded read, pairs the local `gateway_sessions_` map hints at
  are still acknowledged, ingested and lease-renewed.
- **ProxyInventory** works on a non-owning replica. An id the directory does not know keeps
  `received=false` (the agent's retry nack; a local hint helps only on a degraded read or for a
  lost-race id); a degraded read WITH a local hint ingests; an
  ambiguous id is refused. Degrades are counted distinctly.
- **NotifyStreamStatus.** CONNECTED: the guard reads `lookup_route(agent_id)`. On a SUCCESSFUL read
  the local-map fallback is permitted only when the row is absent/tombstoned or the session id is in
  `lost_race_sessions_`; a row carrying a DIFFERENT non-null `session_id` rejects the notification
  (`notify_stream_status/stale_connected_session`). On a DEGRADED `lookup_route`, CONNECTED is
  ALWAYS refused and counted `notify_stream_status/connected_unverified`, whatever this replica's
  local state says (Update 2026-11-13, #5685 (ii): local state is not evidence of the current
  placement once a second replica can supersede the session). DISCONNECTED proceeds on the local-map check when the
  directory read fails (it is a teardown, not an admission), and its presence-row delete (#5678: now
  a session clear; the row is kept for the roster) is gated on
  `removed_current_session || store_removed`. A CONNECTED on a replica with a directory row but no
  local `AgentSession` skips the registry `set_gateway_route`/unpublish (nothing local to update) and
  still announces.
- **Presence correctness (§7a).** `OfflineEndpointStore::upsert` blank-preserves `hostname`
  (newly; `os` has been blank-preserved since #5294, as were `agent_version`/`arch`) and, since
  #5678 (2026-10-12), `session_id`: a blank incoming value never overwrites a known non-blank one.
  A graceful disconnect (`remove_if_session`) clears ONLY the row's `session_id` (session-guarded
  `UPDATE`, #5678); `hostname` and the other fields survive so the offline-inclusive `/hardware`
  roster keeps listing the device with its real last-seen time. Rows are aged out by a clock-guarded
  hourly per-replica prune (`pg::run_clock_guarded_prune` on `preflight_runner_thread_`, keyed on the
  PG-authored `last_seen_at`: 37 d = the 30 d roster window + a 7 d margin, advisory-locked, up to 12
  passes of 1000 rows per hourly tick) (#5678, 2026-10-12), and the decommission cascade below deletes
  a decommissioned agent's row explicitly, so a presence row's `hostname` is never cleared by an
  upsert and goes away only when one of those two deletes removes the row. Gap recorded when this
  bullet was written (pre-existing, not introduced by WS-5): `OfflineEndpointStore` had no
  `delete_agent` and was not a member of the decommission cascade (`AgentDecommissionStores`), so a
  decommissioned agent's `endpoint_state.endpoints` row (including its `hostname`) persisted
  indefinitely, because the only delete was the session-guarded `remove_if_session`, reached from a
  DISCONNECTED the decommissioned agent never sends. **Closed by #5682:**
  `OfflineEndpointStore::delete_agent` deletes the row whatever its `session_id`, and it is the
  cascade's seventh member (`offline_endpoint`), so `DELETE /api/v1/sle/agents/{id}` erases it on the
  shared Postgres, visible to every replica's next presence read (the registry's 3 s
  `kPresenceCacheTtl` read cache aside). A still-enrolled agent that heartbeats again re-creates the
  row, the same "erasure does not unenroll" posture as every other cascade store. A device that is
  never decommissioned ages out through the prune above (#5678). Reads filter by TTL or stale window,
  so a departed row is flagged stale on `/viz` for 7 days and is invisible to scope evaluation.
  `HeartbeatIngestion::ingest` takes the resolved session id, so a heartbeat on a non-owning replica
  (no local `AgentSession`) cannot blank the presence row's `session_id`.

**Local hydration (server-only restart).** The directory rows survive a server restart but the local
registry and `gateway_sessions_` do not, and the gateway only replays `ProxyRegister` for ids the
server LISTS. A purely store-authoritative answer would therefore list nothing and the local registry
would stay empty until each agent re-registered — zero devices in `/api/agents` and the dashboard,
`yuzu_agents_connected` = 0 (`YuzuAgentFleetDrop` fires), and the guardian heartbeat reconcile
reporting `no_session`. So a store-only resolution is still ingested and renewed AND added to
`unknown_session_ids`; the gateway's existing #1197 reconcile replays `ProxyRegister` and the
existing replay-adopt path rebuilds the local session. That path never calls `register_fresh`, never
mints an epoch and never flips `cluster_id`. Convergence is bounded, not instantaneous: the replay is
paced (`registration_replay_session_guard_ms` default 10 s per session, drip spacing 20 ms by default —
about 8.3 agents/s at 100 ms, so 10,000 agents take ~1,200 s; `replay_queue_max` 10,000), and
each response lists at most 4,096 ids (`kMaxUnknownSessionIdsPerResponse`; the truncation flag is
set). Heartbeats are acked and leases renewed throughout, so nothing is reaped meanwhile. This
requires a gateway carrying the #1197 reconcile; an old gateway paired with this server gets the
"without the reconcile" behaviour (no replay; local state stays empty until agents re-register).
In a multi-replica future the same mechanism hydrates a non-owning replica with bounded churn;
that is NOT validated here.

**Deliberate deviation — `routable` is not consulted.** A UNIQUE session match resolves regardless of
the row's computed `routable` flag (lease freshness). A heartbeat IS the lease-renewal path
(`renew_leases`); refusing a lease-stale row would turn a short Postgres blip into a fleet-wide
re-register storm. Tombstoned rows still never match.

**Decision — degraded-read posture is per site, and is not uniformly fail-closed.** CONNECTED on a
degraded `lookup_route` is refused (`acknowledged=false`,
`notify_stream_status/connected_unverified`), whatever this replica's local state says; the same WS-4
4.4 F1 principle as the `ProxyRegister` decide path — never admit what nothing has verified. Since
#5695 the gateway keeps a refused CONNECTED and sends it again (decorrelated jitter, first resend 1 to
3 s after the refusal, at most 60 s apart for the first 15 minutes of refusals and then about 10 minutes apart, no time limit while it holds the session) and treats
`connected_unverified` as transient, so a refusal means "placement is delayed until the directory
reads again", not "lost until the agent reconnects". `yuzu_gw_upstream_notify_dropped_total` does NOT
count it, so the server-side `connected_unverified` counter is the signal; a refused session stays
registered but without dispatch placement until a resend is accepted. The degraded read itself is also counted under
`write_failed{op="session_lookup"}`. BatchHeartbeat and DISCONNECTED are deliberately fail-soft
because refusing them would cause the storm or the teardown loss this design exists to prevent. A
Postgres outage longer than the 90 s lease plus 180 s grace (270 s) tombstones the rows; recovery is
automatic (renewal shortfall → `unknown_session` → gateway replay), with a
`renew_leases/unknown_session` spike. `yuzu_server_gateway_route_degraded_renewal_total{op="batch_heartbeat"}`
counts BATCHES, not pairs: it rises once per `BatchHeartbeat` whose directory read degraded and that
renewed at least one locally hinted pair, after the renewal write succeeded.

**Security notes (CC6.6).** The session id is gateway-asserted; agent identity always comes from the
directory row, never from a wire field. A multi-row match is refused. An unreadable directory is
never treated as "unknown" for replay or listing purposes (a degraded DISCONNECTED for a session
this replica holds no local entry for is still counted `notify_stream_status/unknown_session`, with
nothing to tear down); a session this replica itself registered (a local hint) is still
acknowledged, lease-renewed and ingested during the degrade, which suspends the ambiguity refusal for
that window. The gateway-to-server hop is protected by the gateway peer mTLS plus SPKI pin. Evidence
for these decisions is metrics and server logs only — there is no per-event audit row (volume is
unbounded), except the `announce_connected/session_held_by_other_agent` refusal of #5683 (see the
Update below), which writes a best-effort `gateway.session_held_by_other_agent` row. The `ProxyRegister`
adopt path rejects a presented session id that is not `gw-session-` plus 32 lowercase hex characters
(`proxy_register/malformed_session_id`), and refuses to adopt an id that a different agent's COMMITTED
directory row already holds (`proxy_register/session_held_by_other_agent`, expected rate zero, alert
`YuzuGatewaySessionHeldByOtherAgent`). The same-statement `NOT EXISTS` is only a fast path and is not a
lock: as merged in #5694 two CONCURRENT adopts of one id for different
agents could both land (measured against live Postgres). Migration v5 (#5683) closes that with a UNIQUE
partial index, so the loser now fails 23505 and is refused as `held_by_other_agent`; the ambiguity
refusal (`YuzuGatewaySessionAmbiguous`) remains as defence in depth for a hand-dropped index only.
The guard still cannot see a victim row that is already tombstoned
(an outage past 270 s): a presenter of that id can reclaim it, and the id then resolves to the
presenter until the victim's stream reconnects. If the victim was already listed for replay, its
replay is refused and forces that reconnect; otherwise the window lasts until the victim's next
reconnect for any other reason. Presenting another agent's id
takes a compromised pinned gateway, which can already assert heartbeat and inventory content for every
session it proxies. An ambiguity therefore means duplicate placement, a concurrent-adopt race or a
forged presented id; both alerts are the signal to investigate the adopt path and the presenting
gateway.

**Rolling deploy.** An OLD replica answering a batch reports directory-known sessions as unknown
(its local map is empty after restart), so the gateway re-registers those agents. Drain old replicas
first; the supported topology remains exactly one replica until the safe-to-scale gate lifts (§7c).
No flag or proto field is involved and the gateway needs no restart; slice 2 itself shipped no
migration (the later #5683 migration is described in the Update below), and rollback is safe.

**Validation evidence.** The `[ws5]`, `[gateway_route_wiring]` and `[heartbeat_ingestion]` unit
tags, including a restart-reconcile case (a non-owning replica lists the store-only session, the
lease advances, `ProxyRegister` adoption populates the local session, and the next batch lists
nothing). The WS-9 failover/restart validation script is NOT yet written (follow-on PR-B); that
leaves no automated failover/restart recovery evidence beyond the unit tests (SOC 2 A1.2 gap, stated
honestly).

**Deferred, not silent.** hp-1 (a local session with an empty `gateway_node` and no
stream shadows the directory fallback in `GatewayRouteFallback::prepare`; reachable only with a second
replica, which the gate forbids) and hp-2, both #5685 (hp-1's shadowing and hp-2's snapshot-`os` half
are done: see the Update (2026-11-13, slice 3) below). The UNIQUE partial index on `agent_routes(session_id)` (#5683) is no longer
deferred: see the Update below. Also deferred: the local-only surfaces that still read only
the local registry (`to_json_obj()`, `agent_count()`, the guardian heartbeat reconcile) on a replica
that has not yet been hydrated; the degraded-read CONNECTED local acceptance, closed by the
Update (2026-11-13, #5685 (ii)) below, and the remaining half of hp-1/hp-2 (the stale-placement republish
and the guardian heartbeat reconcile), which stay open on #5685; TSan coverage of the new
paths (not landed with this change; #5278); and the WS-9 validation script (follow-on PR-B). The
local-only surfaces and the WS-9 script are tracked in the WS-5 row of `docs/ha-delivery-matrix.md`.

**Update (2026-11-13, #5685 (ii)): CONNECTED on a degraded directory read is always refused.** The
local acceptance described above is removed. Rule: when the route store is wired and `lookup_route`
fails, `NotifyStreamStatus` CONNECTED answers `acknowledged=false` and counts
`notify_stream_status/connected_unverified` (plus the existing `write_failed{op="session_lookup"}`);
there is no local-hint branch and no `session_is` conjunct, and a lost-race session is refused too.
DISCONNECTED and BatchHeartbeat stay fail-soft, and a server with no route store is unchanged. No
schema change. Why this and not a multi-replica indicator or a durable per-session generation
(Fable-tier architect adjudication): the single-replica cost that motivated local acceptance went away
with #5695 (the gateway resends the refused notice, so the price is a delay, not a loss); no replica
registry or count exists to key an indicator on, and `LeaderElector::is_leader()` is a belief gate that
is also true for the leader of a two-replica fleet; and a generation column cannot be read when the
store is unreadable, so a migration buys nothing for the degraded case. Strict is also better on one
replica: the old accept published in memory while `announce_connected` failed open on the same pool,
leaving the durable row without placement and nothing to repair it, whereas refuse-and-resend lands
both together. **Residuals, not closed:** (1) on one replica, an agent whose CONNECTED lands in a
degraded window is undispatchable for the outage plus up to 60 s of resend backoff, or up to 10 minutes
once the refusal has lasted 15 minutes (the gateway's slow phase, `notify_unacked_slow_after_ms` and
`notify_unacked_slow_max_ms` in `yuzu_gw_upstream.erl`; the durations are from the documented backoff, not
measured); `register_fresh` is fail-closed, so only sessions
registered just before the outage, or a pool-acquire timeout (`kHotReadTimeout`, 500 ms), reach this
branch. (2) A gateway older than #5695 never resends, so the placement is lost until the agent
reconnects (version skew: upgrade every gateway before relying on this). (3) The fallback on a
SUCCESSFUL read is unchanged: a row that is absent or tombstoned (the agent re-registered elsewhere
and then disconnected) still lets a late CONNECTED for the old session republish this replica's
in-memory placement. That is the stale-placement republish (the open part of hp-1: a stale local
session is never reaped) and stays on #5685.
(4) The read-then-supersede window remains; the durable write stays session-guarded. (5) The #4669
compound window (the cluster-affinity check and the write both degrading) is unchanged. The stale-placement
republish and the guardian heartbeat reconcile stay open on #5685, so this does not lift the safe-to-scale
gate.

**Update (2026-11-13, slice 3): hp-1's shadowing, hp-2's snapshot half, #6339, plugin-capability visibility.**
(a) *hp-1 shadowing.* A replica that handled an agent's `ProxyRegister` but not its CONNECTED holds a
session with an empty `gateway_node` and no stream, for which `send_to` returns false; the directory fallback
consulted the store only on a TOTAL local miss, so the agent stayed undispatchable although another replica
held a routable row. `GatewayRouteFallback::prepare` (via `AgentRegistry::needs_directory_consult`) and
`has_remote_presence` now treat exactly that state as a miss. It is the state in which `send_to` cannot
deliver, so no outcome that succeeded changes; what does change on one replica is that such a session (a
direct agent between Register and Subscribe, a gateway agent between ProxyRegister and CONNECTED) costs one
batched directory read per dispatch, and a degraded read for it now sets `route_unreadable` (a
classification change, not a routing change). `send_via_directory` re-checks at send time: if the CONNECTED
landed after the decision it hands the id to `send_to` (which stamps the local placement and applies the
dispatch-tag capability check), and it applies the per-OS kill switch (#5294) to a local session's OS. The
delivery-path read only TRY-locks `stream_mu`, so a stalled stream write cannot stall the dispatch gate. Follow-up, deliberately not done here (touching Erlang triggers the gateway rows): the header comment of `gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl` (about lines 169-173) still quotes the old log text and describes `connected_unverified` as conditional on a local session; update it with the next gateway-touching change.
(b) *hp-2, snapshot half.* The fleet snapshot's `os` on a replica with no session comes from the presence row
(a primary-key read, only when this heartbeat's presence write succeeded; local wins; blank stays blank). The
guardian heartbeat reconcile on a non-owning replica is done in part, below (Update, HA WS-5 PR A): a local session that cannot deliver is
routed through the directory; an agent with no local session at all still reports `no_session` until the gateway's replay lands, an
accepted residual awaiting the project lead, so #5685 stays open until then. (c) *#6339.* `resolve_sessions` refuses a session id whose
local map and directory row name different agents (`session_lookup/agent_mismatch`) and lists it for replay (not
counted as an unknown session), so the gateway replays `ProxyRegister` and the register path decides who holds it (the agent that is not the
row's holder is refused `held_by_other_agent`); the no-row `announce_connected` probe is not added. This
narrows the BatchHeartbeat and ProxyInventory attribution only: the tombstoned-victim CONNECTED window of
the 2026-10-22 update is unchanged.
(d) *Plugin-capability visibility (§7a presence, extended in place).* Migration v5 of `OfflineEndpointStore`
adds a side table `endpoint_plugins(agent_id PK REFERENCES endpoints ON DELETE CASCADE, session_id,
plugin_names text[])`, written once per session by the owning replica's heartbeat after its upsert. A side table,
not a column on the hot row, because that row is rewritten on every heartbeat. A read joins on the list's
session equalling the endpoint's current session, so a list from an older session is never served for a newer
one (it reads as unknown). `AgentRegistry::ids_missing_plugin` merges the live ids whose published list lacks
the plugin (per-plugin result cached for the presence TTL, one refresher per plugin, no registry lock held
across the database read). Local wins; an agent with no list, a degraded or truncated read, and every protective
action fail open or stay exempt. The read is skipped altogether unless the durable presence holds more rows than
this replica has sessions, so a single replica never pays it (local sessions whose presence row has not landed,
a tripped batch or a failed upsert, can offset real remote rows and switch the withhold off for that window: an
under-withhold, not a wrong refusal); a caller that arrives while a refresh is in flight
is served a previous entry only if it is under 30 s old (else it fails open); a list the caps would cut (over 256
names, an empty or over-64-byte name) is not stored in part, because a missing name would read as absent; the
heartbeat publishes only for the registry's current session and backs off 60 s after a failed write. A published absence is only a CANDIDATE: the read returns each agent
with the session that published the list, and `ids_missing_plugin` withholds it only while the agent's ROUTABLE
directory row (`agent_routes`) still names that same session. The check is one narrow statement per dispatch
(`GatewayRouteStore::confirm_sessions`: the candidates' (agent, session) pairs joined to the primary key, the
routable predicate on the DB clock, only the matches returned, bounded to 2 s by `SET LOCAL statement_timeout`),
never cached, run with no registry lock held, admitted at most twice at once (a caller past that withholds
nothing and is counted `shed`) and counted on `yuzu_server_plugin_absence_confirm_total{outcome}`; an agent that
registered on this replica while the read was in flight is re-checked and not withheld. The two stores stay single-schema owners and are
composed in C++ through an injected reader (`make_route_session_confirmer`), not in SQL, so ADR-0012 §3's
cross-store owner is not needed. The registration that creates a new session rewrites `agent_routes.session_id`
before the agent is handed it (`register_fresh`, which fails closed on a store error) and leaves the row
unplaced, so a restarted agent's old list stops matching at that instant: no dependence on a best-effort clear,
on the new session's first heartbeat, or on the candidate cache (3 s, up to `kMaxStaleServe` = 30 s while a refresh is in flight, which is harmless here because the confirmation read is never cached). No row, a tombstone, an expired or unplaced
row, a different session, a degraded or throwing confirmation read, or no wired reader all fail open (the agent
is dispatched to and answers for itself): an under-withhold, never a wrong refusal. Two consequences. A
direct-connect agent has no directory row, so cross-replica `plugin_not_found` applies to gateway-fronted agents
only (consistent with §2: gateway-fronting is mandatory in HA, and a non-owning replica cannot deliver to a direct
agent anyway); and an agent that was gateway-connected and then reconnects directly keeps its old row, so its old
list can still match on a non-owning replica until the row is reaped, a wrong cause label on an agent that
replica cannot reach. The confirmation is as of the moment of the read, so a session registered an instant
later is the ordinary race any dispatch has.

The ARRIVAL mirror (`mirror_arrival_to_presence`, fired where a
stream is established: direct Subscribe start and gateway CONNECTED on any replica, never in Register) still
deletes plugin lists published by OTHER sessions of the agent (`clear_plugins_of_other_sessions`, best effort,
250 ms acquire, counted `op="clear_plugins"`) as housekeeping: its failure changes no verdict. It is skipped for
a lost-race session (it would delete the winner's list), and the direct Subscribe call site is pinned by a
source-text gate, not by a behavioural test.

Cost and limits: one directory query per dispatch over the candidate ids (up
to the 100,000-row cap of the candidate read), only when the durable presence holds rows beyond this replica's
own sessions; measured on a scratch Postgres at about 60 ms for 50,000 ids and 100 to 120 ms for 100,000, with
one pool lease held for it, and not measured end to end in the server (the pool is shared with presence upserts, lease renewals and registration; the cap of two in flight and the 2 s statement bound are what keep a dispatch burst from taking it over, at the price that under a burst the cross-replica `plugin_not_found` is switched off, visibly, on `shed`). Not done, to be tracked before the safe-to-scale gate lifts: confirming only the dispatch's resolved targets, a duration histogram, an alert on `degraded`/`shed`, and a TSan/ASan run of the new locking. An agent's plugin set is fixed for its process lifetime (`plugin_names_` is appended only by the startup plugin load in `agent.cpp`), so a published list cannot go stale inside one session. A gateway crash that leaves the old route row routable keeps the reconnect-directly case above alive for the 90 s lease.

Reasoned, not tested end to end: an
OLDER session can be written back into `agent_routes.session_id` only by `reclaim_tombstoned_session` (guarded
on `session_id IS NULL`) after the newer session's row was tombstoned, which leaves the row unplaced (so it does
not match; pinned by a test) and needs the agent to have no live stream; the reap paths that could tombstone a
live session take at least 300 s, so the reading holds for the default 90 s `session_timeout` and weakens as
that value approaches 300 s (the row is then still unroutable until a re-announce); if the `endpoint_plugins` row is removed (decommission or prune racing a live session) the list is
not republished until the agent re-registers, so visibility fails open; sustained `truncated` on
`query_without_plugin` (above 100,000 live agents) switches the cross-replica withhold off with no alert; while
every session lacks a delivery path (after a directory outage) an unfiltered broadcast takes the per-id path with
one batched directory read per dispatch, and a no-path session whose directory row is stale can be reported
queued although it never reaches the agent (the same shape as spike finding 10). Not measured: the query cost at
fleet scale, and the one extra write per session.
(e) *Update (HA WS-5, #5685): the Guardian reconcile's send through the route directory.* The reconcile flow
only reaches its send for an agent this replica holds a session for. After a server-only restart (or when the
gateway replays a registration to this replica) that session is adopted from the replay and has no delivery path
(empty `gateway_node`, no stream) until its re-announced CONNECTED reaches this replica; `AgentRegistry::send_to`
returns false for it, so the push counted only `yuzu_server_system_reserved_push_total{result="undelivered"}`.
`ServerImpl::send_guardian_push` now asks `resolve_guardian_directory_route`
(`guardian_directory_route.hpp`) when `needs_directory_consult` holds: one `lookup_routes` read, then `routed`
only if the row is `routable` (DB clock), names a cluster, and its `session_id` equals the session the reconcile
started with; `send_via_directory` queues the push for that cluster (`result="sent_remote"`, audit detail ` via the
route directory`). A degraded read is `unreadable`: nothing is sent and the reconcile aborts as `degraded` with an
`ABORTED` audit row. A row for another session, an expired lease, an unplaced row, a tombstone or no row is
`no_route`: counted `undelivered`, because a push built for one registration must never reach another's cluster.
`GuardianDirectoryRoute` reads no OS or attribute from the directory, so no scope or identity is derived from it:
the flow's scope evaluation and OS filter still use this replica's own session, and a replica with no session at
all still reports `no_session` (the residual below). *Accepted, documented:* (1) two replicas can each push one
agent (the claim and the budget are per replica and the reconcile is not fenced by the leader epoch, so the pushes carry the same generation and
converge, but each has its own command id, which the agent's replay dedup does not collapse, and its own
`guaranteed_state.reconcile` row); (2) an agent with no local session on this replica reports `no_session`
until the gateway's replay lands. The replay guard (`registration_replay_session_guard_ms`, 10 s per
session) limits how often one session is re-queued, not the number of rounds, so this is bounded (about 1,200 s for 10,000 agents, the earlier estimate above) only while one replica serves the agent or the gateway's upstream channel is sticky; across replicas convergence is probabilistic (7c) and is pending #5649; (3) gateway-fronted agents only, since a
direct-connected agent never has a route row; (4) the session-held, no-delivery-path arm of `send_via_directory` (the arm this reconcile
uses, since it always holds a session) does not apply `send_to`'s gateway-capability check, as for operator dispatch; it also applies the per-OS kill switch, which withholds nothing here because `__guard__.push_rules` is a protective action (`is_protective_action`) and so exempt, so do not count on a kill switch to stop this push (if a CONNECTED lands between the route read and the send, `send_via_directory` hands the push to `send_to`, which does check, and the outcome is still labelled `sent_remote`). The match is deliberately STRICTER than the other `send_via_directory` callers (`GatewayRouteFallback`), which take any routable row, because this push is built from this replica's own session state; do not harmonise them. (5) The flow hands the route resolver the session id the run started with (#8906), and the resolver's first statement, on every arm (in this replica's registry only: a re-registration served by another replica is seen on the directory arm through the row's session id once that replica's route row has landed, and is not seen on the `not_needed` arm (direct-stream or gateway-attached), where this replica's own entry is unchanged until its disconnect or reap) and with or without a store, refuses (`no_route`) when that id is empty or the registry no longer holds it; it compares again after the directory read. A refusal is counted `undelivered` (`yuzu_server_system_reserved_push_total` and the reconcile result), the claim is kept, and the reconcile is retried once the 25 s slot has passed, when the fresh run reads the new session (after a same-replica re-registration; on the directory arm, after a re-registration served by another replica, the refusal repeats each slot until this replica's entry is dropped or reaped). That closes a re-registration that completes before the resolver's compare, including one landing across the dispatch-record write in `build_classified_command`, on every arm (in this replica's registry only, as above). It does not close the gap between the final compare and the registry's own lookup at send time (`send_via_directory`'s or `send_to`'s `agents_.find`): that gap is not covered by one lock, and its duration has not been measured. A re-registration inside it can still queue the push for the superseded registration's cluster: the rules were built for the old session and carry the same generation, so no later heartbeat repairs it until the generation moves (accepted, documented). The effect needs the old and new sessions to differ in what the push was filtered on (scope tags, hostname or OS); that is inferred from the filter's inputs, not measured. For a gateway agent no server-side compare can bind delivery to a session, because the send queues `{agent_id, wire, cluster_id}` by agent id and `forward_gateway_pending` forwards by agent id; an `AgentRegistry::send_to` overload taking an expected session id is the known next step and would bind direct stream writes only. An undelivered push, by contrast, is retried by a later heartbeat. The operator push path (`guardian_push_fn_` and its REST, MCP and dashboard callers, and baseline deploy) has the same session-binding gap, predates this change and is not covered by it. Closing note on the list above: whether the re-announced
CONNECTED reaches the adopting replica depends on the gateway's upstream channel staying connection-sticky (7c,
#5649); this change does not decide that. #5685 stays open until the residual in (2) is accepted by the project
lead, and it also still holds the stale-placement republish (see the Updates above); the safe-to-scale gate is NOT lifted.
(f) *Slice 13.7 (#7062).* The server's gateway management channel sends a keepalive ping every 30 s with a 10 s
timeout, also while idle, so a node that stops answering without closing the connection is found in about 40 s
(from the code, the cowboy listener having no minimum ping interval, and a unit test through the `channel_via`
seam; the final call into `grpc::CreateCustomChannel` is by inspection and detection is not measured against a
real silent-drop fault). A forward that fails UNAVAILABLE is retried up to 3 times with the same command id, so a
drop after the gateway accepted a command can send it again; the agent's dedup store makes that effectively-once.
(**Update 2026-12-17:** no longer so. Only the wait for a connection is retried; a command that was sent is never sent
again. See the invariants in `server/core/src/gateway_forward_executor.hpp`.)
The decision recorded with it (the manual and #7062): one name in front of every gateway node (TCP pass-through,
a certificate SAN for that name, the same management peer settings on each node) is the shape the spike
exercised; a multi-address DNS name was not tried; an address-list syntax is deferred; the server has no second
address or failover of its own. `YuzuGatewayForwardUnavailable` alerts on `yuzu_server_gateway_forward_total{status="unavailable"}` rising. The H7 control run (#7051) has since been recorded in `docs/ha-spikes/ws13-0-h7-control.md` (one host, small numbers; it does not claim 13.7 closed). Still owed before 13.7 is claimed closed for the gate: a silent-drop run, and a quarantine and release delivery check behind a dead management node, including that the reconciler's re-drive (it runs only on the current leader server, so it also depends on that server's management address) after a `gateway_unavailable` frame (a failure frame with no `status|` line read as unknown state, then a status read) works as the code reads. Not covered by the alert: the dispatch audit row says sent and the failure is recorded on the execution row only.
The safe-to-scale gate is NOT lifted.

**Update (2026-10-22, #5683): UNIQUE partial index on `agent_routes(session_id)`.** Migration v5 of
`GatewayRouteStore` replaces the non-unique `agent_routes_session_id_idx` with
`ux_agent_routes_session_id` (`UNIQUE ... WHERE session_id IS NOT NULL`; NULLs are tombstones and never
collide). It serialises the cross-agent adopt race the `NOT EXISTS` guard could not: the second
transaction waits on the first's uncommitted index entry and then fails 23505, which
`reclaim_tombstoned_session` maps to `held_by_other_agent` (the existing `FAILED_PRECONDITION` refusal) and
`announce_connected`'s fallback insert maps to a new `session_held_by_other_agent` flag (the CONNECTED
handler unpublishes the in-memory placement, answers `acknowledged=false`, counts
`announce_connected/session_held_by_other_agent` and writes a best-effort
`gateway.session_held_by_other_agent` audit row without the session id). This covers a presenting agent
that has NO directory row (the fallback insert is what the unique index refuses). An agent that still has
a row, including a tombstone, is not covered: the insert's `ON CONFLICT (agent_id) DO NOTHING` arbiter
hides the index conflict, so its CONNECTED lands as `session_mismatch` and does not unpublish. That is
the tombstoned-victim residual listed under "Still open", unchanged by this change.
`register_fresh` keeps failing closed (`db_error`) on a collision: a server-minted id (128 random bits)
can only collide through an RNG fault or a planted row, and a distinct error line is logged. Only a
violation of THIS index is remapped; any other 23505 stays `db_error`.
The old index is dropped, not kept: `lookup_by_sessions` and the reclaim check are served by the new one
(an `EXPLAIN` test pins it), and `renew_leases`/`deregister` also constrain the primary key.

*Duplicates that already exist.* The migration takes `LOCK TABLE agent_routes IN ACCESS EXCLUSIVE MODE`
first (`lock_timeout` 30 s, `statement_timeout` lifted). Only `DROP INDEX` needs ACCESS EXCLUSIVE (the
dedup `UPDATE` needs only ROW EXCLUSIVE); it is taken up front so a later lock upgrade cannot deadlock
against another replica's read-then-write transaction and no writer can commit a new duplicate between
the dedup and the build. The old index is dropped with `IF EXISTS` (a hand-dropped one does not abort the
migration); the `CREATE UNIQUE INDEX` deliberately has no `IF NOT EXISTS`.
The migration tombstones EVERY row of any group sharing a session id (the five placement columns
NULLed; `connection_epoch` and `home_cluster_id` kept, the shape `deregister` writes), then builds the
index; a pre-existing object of that name aborts it atomically (the tombstones roll back too), by design:
the operator drops it and restarts. It tombstones all rows rather than keeping one: a group has no
determinable owner (no `created_at`; the newest `updated_at` is the later adopter, i.e. the likelier
forger) and this is exactly what the reaper already does to both rows 270 s later. Each affected agent
recovers through the existing renew shortfall -> gateway replay -> `reclaim` path, where the first
reclaimer wins and the other is refused and reconnects.
Evidence is the pre-seeded counter `yuzu_server_gateway_route_session_dedup_total` (rows tombstoned by
THIS start's migration, expected 0; present only with `--gateway-upstream`) plus one WARN log with the
count only; there is no audit row (the audit store is built after the route store). The durable record
is the `route_meta` key `v5_session_dedup_tombstoned_rows`; a later start logs it once at INFO and the
counter reads 0, so a future alert on it must use `> 0`, not `increase()`. When two server processes
migrate the same database concurrently, each reads the winner's count, so the counter may be reported
twice. The tombstoned agents race to replay, so some replays are refused as `session_held_by_other_agent`
and raise `YuzuGatewaySessionHeldByOtherAgent` right after the migrating boot. The operator guidance (in
`docs/user-manual/gateway.md`) calls those refusals the one-time migration artifact ONLY IF BOTH hold:
(a) the number of `op="proxy_register"` `session_held_by_other_agent` refusals since that start,
summed over every server replica, is at most N, the number of rows migration v5 tombstoned on that start
(`yuzu_server_gateway_route_session_dedup_total` on the migrating start; the `migration v5 tombstoned N`
WARN, or the `route_meta` value after a restart), because a tombstoned group of k rows can produce at
most k-1 refusals (N is a safe upper bound); count the refusal WARN lines rather than the counter if any
replica restarted since the migrating start (the counter resets on restart); any `op="announce_connected"` refusal is NOT the artifact;
and (b) they all occur within that start's window: one or two agent heartbeat cycles (30 s by default,
`--heartbeat` changes it), plus the gateway circuit breaker's backoff if it opened (up to 30 s on a
gateway that includes #5695, cap `circuit_breaker_max_reset_timeout_ms` in `gateway/config/sys.config`;
up to 300 s on an older gateway), plus the replay (on a #5695 gateway a random start delay of up to 1 s,
`registration_replay_start_jitter_ms`, then up to 24 registrations in flight at once,
`upstream_replay_concurrency`; on an older gateway a drip of about 20 ms per agent): allow roughly 2
minutes at the defaults when every gateway includes #5695 (plus the replay itself: the gateway's agent count times the server's `ProxyRegister` time, divided by 24; about 10 s for 5,000 agents at 50 ms a call), or roughly 6 minutes plus 20 ms per agent if any gateway is older. Refusals past that window, or
more than N, are
NOT the artifact (escalating errs on the safe side): treat them as a forged or colliding id and
escalate. Refusals inside the bound and the window are still NOT proof of benignness (a forged presenter
acting at the same time could hide inside them, and a forger that wins the reclaim of a tombstoned id
makes the legitimate agents' refusals look identical): the rule only lets
an operator stop escalating once refusals have stopped inside the window, so the count is re-checked
after the window and the alert is not silenced beyond it. The counter keeps its migrating-start value
for the whole process lifetime, so it proves nothing about timing; timing comes from the WARN
timestamps, and if the migrating start's time or log cannot be found the operator escalates.

*Deviation from ADR-0008, signed off.* The build is a plain transactional `CREATE UNIQUE INDEX`, not
`CONCURRENTLY` (the migration runner has no non-transactional kind, #4432). Fraser (project lead)
approved this on the strength of ADR-0053 "Update (2026-10-20)", the maintainer's decision that rolling
upgrade is not supported at this stage (recorded for `SoftwareInventoryStore` v7, measured at 4M rows in
`docs/postgres-migration-ladder.md`; ADR-0053 reports its own CaStore v5 `ca_issued` builds at 1.3 s for
250k rows and 8.6 s for 1M). It is recorded as a controlled exception, sign-off: project lead. The
exception ends at the first of two events: rolling upgrades become supported, or #4432 delivers the
non-transactional migration kind (ADR-0053's sunset condition); after either, the next `agent_routes`
index must use that kind. `agent_routes` is O(fleet) (one row per agent plus soft tombstones). A first
measurement on a local PostgreSQL 18 container with `fsync=off` (1,000,000 rows, no duplicates) took about
6.4 s under the lock (dedup 1.9 s, build 4.4 s); a re-measure on a default PostgreSQL 18.4 container gave
about 0.6 s at 200k rows, 2.4 s at 1M and 22 s at 10M (about 900 MB of WAL), roughly linear. The lock
blocks every other statement on the table from any process. On lock-timeout expiry the migration rolls
back, the store fails to open, the server exits and a supervisor restart retries about every 35 s
(`docs/user-manual/upgrading.md`). Rollback to an older binary boots and works (it skips versions it
knows and its queries are served by the new index), but its racing duplicate write now fails as a generic
route-write error (`yuzu_server_gateway_route_write_failed_total{reason="db_error"}`): `ProxyRegister`
fails closed (`UNAVAILABLE`) and `announce_connected` stays fail-open (the in-memory placement is not
unpublished). The dedup tombstones are not undone.

*Still open.* The tombstoned-victim window above is unchanged (a tombstone holds NULL, so no index can see
it); it is tracked in #6339. This change does not touch #5685 and does NOT lift the safe-to-scale gate: it is the first
cross-REPLICA serialisation of a session adopt, not a second-replica safety proof.

### 7g. Gateway-to-server upstream topology — several servers is the standard (2026-10-11)

**Stated production topology (maintainer, 2026-10-11).** Dozens to hundreds of gateways; always at least
two servers; very likely globally only two PostgreSQL databases in a streaming-replication pair. A gateway
therefore dials SEVERAL upstream servers as the normal case, not a lab configuration. This section records
what that changes. It is a **design direction**. Three parts are built: the breaker classification below, the
server-side half of item 3 (Update 2026-12-02) and the per-endpoint breaker with failover (item 2, PR #10090).
None of the rest is implemented. The only multi-server runs are lab runs on one two-replica rig: the
registration reconcile (Update 2026-12-10) and the breaker (`docs/ha-spikes/ws13-6-two-replica-probe.md`).

**What it supersedes.** Section 7c's "Multi-replica statement" rests on the shipped gateway using ONE
upstream channel and connection, so that a gateway's calls are connection-sticky to one core replica. That
premise no longer holds as a default. Likewise the gateway guidance to "keep one connection per gateway"
and the boot warning for a channel with more than one connection (`docs/user-manual/gateway.md`,
`yuzu_gw_app:warn_multi_connection/1`) describe the case this topology makes ordinary. Both are
reworded to match the decision (Update 2026-12-02, not yet ratified; the Update of 2026-12-10 records what changed) and both KEEP the instruction to run one connection
per gateway until the gate lifts.

**Consequences, each tracked as its own issue:**

1. **Explicit backpressure (#5647).** A database failover degrades BOTH servers at once, so every gateway
   sees errors from every server together. A circuit breaker is the wrong response (it drops every agent a
   gateway holds); the server should say "retry in N ms" with the gRPC pushback trailer
   (`grpc-retry-pushback-ms`) and the gateway should treat that as a pause, not a failure.
2. **Per-endpoint breaker and failover (#5648).** Before PR #10090 there was one breaker per gateway,
   whatever the channel listed; there is now one per upstream endpoint, with one retry on another closed endpoint for the idempotent calls
   (a layer-4 VIP is still one endpoint with one breaker). One dead server out of two must not stop the gateway using the other.
3. **The reconcile decision (#5649).** Either the verdict/replay/re-announce reconcile (7c) is made sticky
   to one upstream endpoint on the gateway side, or it is made safe on any replica on the server side
   (adoption that does not wipe placement; see #5244). Decided 2026-12-02 (see the Update below; the decision is
   recorded for the project lead to ratify, not yet ratified); 7c's convergence claim holds for one replica only,
   and two-replica runs exist only as lab measurements on one rig (Update 2026-12-10).
4. **Herd sizing (#5650).** The breaker's open interval is deterministic (10 s doubling to 30 s by default since #5695; 300 s before) and the
   reconnect jitter is narrow; with hundreds of gateways, probes and reconnects must be spread.
5. **Defaults and guidance (#5651).** Reference configs, the boot warning, the wizard and the Settings page
   must treat a two-server channel as the standard.

**Shipped separately from the upstream-client change.** The breaker counts only server faults: a gRPC answer that blames the request
(`INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS`, `PERMISSION_DENIED`, `FAILED_PRECONDITION`,
`OUT_OF_RANGE`, `UNAUTHENTICATED`) is the server answering correctly and no longer counts towards opening it.
`RESOURCE_EXHAUSTED` stays counted until item 1 lands.

**SRE implications.** Alerts keyed on the single breaker (`YuzuGatewayUpstreamCircuitOpened`) become
per-endpoint signals once item 2 lands; a fleet-wide simultaneous breaker open is the signature of a shared
cause (the database pair), not of one bad server, and the runbook should say so.

**Update (2026-12-02, #5649, superseded in part by the Update of 2026-12-10 for "not yet run on two replicas"): the reconcile is made safe on any replica, in two parts; convergence is probabilistic and not yet run on two replicas.**
Decision (option (b) of item 3, recorded here for the project lead to ratify): the server side is made safe on any replica; the gateway is not made sticky.
- **A replay of a session this replica already holds is a no-op.** `ProxyRegister` answers it (accepted, the same session id) without calling `register_agent`, so `gateway_node`, `wire_capabilities` and `stream_home_id` are kept. It applies only when the adopt rests on a live row this replica just renewed (`renew_leases` >= 1), or, with no directory configured, on this replica's own `gateway_sessions_` entry, and the registry holds that exact session. It does NOT apply to a reclaim of a tombstoned or absent row, a re-enrolment with a single-use token, a stale or different session (still refused `FAILED_PRECONDITION`), or a replica that does not hold the session; those take the full install as before (tests: `[ha5649]` in `test_gateway_route_wiring.cpp`).
- **A replica that holds a session with no delivery path asks for the replay itself.** `BatchHeartbeat` lists for replay a directory-matched session that the local registry holds (`session_is`) but that has no local delivery path (`lacks_local_delivery_path`), unless the directory read is degraded, the id is over-length or the session lost its epoch race. These are not counted as `unknown_session`.
- **What is NOT closed.** (1) Convergence is probabilistic, not bounded: with several upstream servers the channel picks a replica per call, so the replay, the re-announce CONNECTED and the verdict can each land on a different replica; a per-session replay guard (10 s) bounds the rate, not the number of rounds. (2) The no-op skips the device-token revoke sweep (#823), the root-group add, the agent-online publish and the client-leaf signer, because the identity did not change. The skip does not mean the sweep already ran: a first-ever registration skips it too, so a device token minted since is kept (#9199). A first root-group add that failed is no longer repaired by a replay. (3) The self-heal cannot be told apart from an unknown id in the gateway's replay count, and on a small fleet it inflates that count. (4) The gate metric `renew_leases`/`unknown_session` is necessary but no longer sufficient: the second signal is `batch_heartbeat`/`replay_no_delivery_path`, and `proxy_register`/`replay_noop` counts the no-ops (`yuzu_server_gateway_route_desync_total`; neither is a rejection). (5) The TOCTOU between the session check and the install (#5685) and ghost sessions are unchanged. (6) The WS-9 scenario now exists, as the `converge` and `settletime` subcommands of `scripts/ha/ha-gateway-two-replica-probe.sh` (Update 2026-12-10); the run count, settle time and window the gate requires (section 7 "Decided 2026-11-04", item (2)) are the script's lab default, and the project lead has not accepted a run as the gate's run. A second server replica remains unsupported.

**Update (2026-12-10, #5649, a factual stamp; every ruling below awaits the project lead).** Since the Update of 2026-12-02: the gateway replays in full only on `BatchHeartbeatResponse.directory_unknown_session_count` (proto field 5, #9214, PR #9697, merged 2026-12-06), not on the count of listed ids; and the `converge` and `settletime` subcommands of `scripts/ha/ha-gateway-two-replica-probe.sh` (PR #9750, merged 2026-12-08) run the gate's two-counter criterion on a rig made with `up --upstream pair`. Measured on one 20-agent rig on one host: over 9 `settletime` runs the last rise of `replay_no_delivery_path` came 228 to 859 s after the fleet re-registered (859 s came from a run capped at 900 s, so it is a lower bound; nothing rose after 538 s in the three runs watched for 1800 s), and a 5-run `converge` pass at settle 1200 s and window 600 s passed 5 of 5, before the final hardening commits of that script. A single 100-agent repeat of the pass (one host; current gateway, older server and agent build) is recorded in `docs/ha-spikes/ws5649-converge-100-agents.md`: 4 of 5 runs passed and the script marked the pass INVALID. Run 1's failure is not explained, and a probable no-op replay loop that the criterion does not watch is tracked in #10361. The figures 5 runs, 1200 s and 600 s are the script's own lab default for 20 agents on one host; they are not an SLO and not a production convergence bound. The harness follow-ups are #9820 and #9822. **Awaiting the project lead, not decided here:** ratifying option (b) of item 3; accepting 5 runs, a 1200 s settle and a 600 s window (or other figures) as the gate's criterion; the #5685 residual and the no-op skips (point (2) above); whether slice 13.6 (#7082) moves inside the gate. #5649 is open, #5648's breaker was not built when this was stamped (it is built since, in PR #10090; whether that satisfies the gate item is not decided), and the gate is NOT lifted.

**When #5648 lands, every statement that the gateway has ONE breaker stops being true and is updated in the same change (done in PR #10090).** Find them with a grep for `breaker|circuit` over `docs/user-manual/gateway.md` (the tuning rows, the hold and probe semantics, the replay and log rows, the `/readyz` check list, the several-replicas section), `gateway/apps/yuzu_gw/src/yuzu_gw_app.erl` (the `warn_multi_connection/1` boot warning and its comment), `gateway/apps/yuzu_gw/src/yuzu_gw_health.erl` (the `/readyz` doc comments) and `docs/prometheus/yuzu-alerts.yml` (the breaker alerts and their comments); and update the "not built" wording in the gate clause above, in `docs/ha-delivery-matrix.md` (gate clause, WS-4 row, the 2026-12-10 stamp) and in `.claude/skills/ha/SKILL.md`.

### 7h. Transport security and topology (ADR-0074, 2026-10-28)

**Status: proposed with ADR-0074; to be ratified at the end of its wave 0.** Added by Nathan Dornbrook. This section records what ADR-0074 proposes in this ADR's terms; the decisions themselves and their reasons are in ADR-0074. Every bullet below is proposed, not shipped.

- **Gateway and server** admit each other by CA trust, then identity in the certificate, then revocation, in both directions, instead of per-pair SPKI pins (ADR-0074 D1).
- **Section 2 stands.** In HA every agent terminates on a gateway. ADR-0074 adds mutual TLS at that edge: a separate enrollment port, and a main port that requires a client certificate (ADR-0074 D2).
- **Section 7g, item 3 (#5649):** the 2026-12-02 update above makes the reconcile safe on any replica without making the gateway sticky (option (b)); its convergence is probabilistic and not yet run on two replicas. ADR-0074 D12 proposes, on top of that, that each agent's stream goes to one server chosen by consistent hashing on `agent_id`, so the reconcile is also sticky on the gateway side. It must still be shown correct when an agent's owning server changes (server loss or drain). A server that does not own an agent cannot reach it today (`AgentRegistry::send_to` only reaches agents in its own memory), so ADR-0074 D12's "any server sends straight to the gateway" is new server code.
- **Adds to section 7g:** gateways find servers by DNS, and agents find their first gateway by DNS (ADR-0074 D9, D12).
- **Agent-to-cluster affinity (#4669, the sticky `home_cluster_id`) is dropped (decided by Nathan Dornbrook on 2026-10-29).** Draining moves agents across gateways and possibly clusters (ADR-0074 D11), and from ADR-0074's wave 4 the choice of gateway is free within the agent's tenant and, for a fixed machine, its zone (ADR-0074 D9, D10). Until ADR-0074 D5 lands in its wave 2, a compromised gateway holding a valid gateway certificate can claim any agent's route; D5 (a per-session agent signature, server-signed commands and gateway lists, agent-signed results) closes that only once the route write depends on the server's verification of the session's agent signature, which ADR-0074's wave 2 makes so. Nathan Dornbrook accepted that gap by name on 2026-10-30, until ADR-0074's wave 2. One Erlang cluster of gateways is one `cluster_id` (WS-4 4.3): every member carries the same id, and a `cluster_id` mismatch check at join guards against misconfiguration only, because admission is the TLS distribution certificate (ADR-0074 conflicts 1 and 6).
- **Gateway state:** no per-agent state beyond the connection. Fleet-level state any gateway could rebuild (cached CRL and the highest CRL number seen from each issuer, in memory only; drain flag, gateway list, cluster membership) is allowed (ADR-0074 conflict 5).
- **Section 8, PKI:** the CA issues SPIFFE-form identities, 24-hour agent certificates and 7-day gateway and server certificates, from an issuing intermediate under the Yuzu root (created at first boot; decided by Nathan Dornbrook on 2026-10-30) or a customer-signed intermediate. Gateways pull the CRL that `CaStore::publish_next_crl` publishes; the published CRL drops revoked certificates past their notAfter while `ca_issued`'s revoked rows stay append-only (the PKI routed-concern wording, and section 8's sentence that each CRL is a superset of the one before it and that numbering is `MAX(version)+1` with no gaps, are amended in ADR-0074's wave 1). CRL signing never waits for a standby, so losing a standby or a failover does not make gateways fail closed, and the CRL number never goes backwards or repeats across a failover: servers derive it from the signing time, and gateways keep the highest number they have seen from each CRL issuer in memory only and trust the first good CRL they fetch from an issuing intermediate after a restart (the root's CRL rule is set in ADR-0074's wave 1), so gateways stay stateless (decided by Nathan Dornbrook on 2026-10-30, ADR-0074 D7). The SPIFFE trust domain is a random UUID generated at install, unless the operator sets one at first boot (locked afterwards). Renewing every 12 hours means about 28 signatures per second at 1.2 million agents, so the signing path and CRL size must be measured before the agent edge changes (ADR-0074 D3, D4, D6, D7). By default the root stays online behind `KeyProvider` and the intermediate renews itself; operator-supplied certificates are accepted only through subordinate mode from ADR-0074's wave 1; each renewal carries a generation counter that must survive a failover (ADR-0074 D4, D6, D13).
- **Sections 11 and 13, Postgres (decided by Nathan Dornbrook on 2026-10-30, ADR-0074 conflict 8):** asynchronous replication by default, replacing ADR-0074's earlier proposal of one synchronous standby that never degrades; RPO zero for acknowledged writes is no longer a target, and each store's failover loss must meet the requirement ADR-0074 D13 sets for it in ADR-0074's wave 1 or wave 6; write downtime under 60 seconds; no standby reads in the first version; one DNS name or a multi-host DSN with `target_session_attrs=read-write`. Patroni is the on-premises reference (ADR-0074 D13). The shipped default is unchanged until ADR-0074's wave 6 changes it; see the dated updates at the end of sections 11 and 13.
- **Gateway drain** is a new operator action through the server: weight zero, GOAWAY in staggered batches over a window, and results accepted through a different gateway than the one that carried the command (ADR-0074 D11). It relies on WS-0's durable command idempotency within its bounded ring, and needs new code: gateways forward results for commands they did not dispatch, and a re-drive for lost operator results (ADR-0074 D11.4). Drain is an explicit step before a stop; a bare stop runs a fast drain that fits the platform's stop grace, and ADR-0074's wave 4 sets an 11-minute stop grace for the gateway and the server (the shipped Compose files, the files the Compose Wizard generates, the systemd units, and any Kubernetes manifests, none of which ship today); today it is 40 seconds for a gateway, and for the server 210 seconds in the shipped Compose files and its systemd unit and Docker's 10-second default in a wizard-generated file (#4950) (decided by Nathan Dornbrook on 2026-10-30, and for the systemd unit and the server on 2026-10-31, ADR-0074 D11).
- **Zones, regions and tenants (decided by Nathan Dornbrook on 2026-10-30):** Yuzu ships single-tenant installs (one customer per install, the on-premises norm; decided by Nathan Dornbrook on 2026-11-01) and multi-tenant SaaS installs, where one install may host several customers (decided by Nathan Dornbrook on 2026-10-30). The tenant is a security boundary designed once for both: a single-tenant install is exactly one tenant, with nothing for its operators to configure (ADR-0074 D3). A tenant id is a random UUID with a display name, kept in one Postgres `tenants` table that every agent and gateway record references, settled before ADR-0074's wave 1 (decided by Nathan Dornbrook on 2026-11-01, ADR-0074 D3). A tenancy ADR covering both modes is required before ADR-0074's wave 4. An agent's gateway list holds only its own tenant's gateways: a fixed machine gets its own zone's only, keeping section 7's "no cross-zone failover"; a roaming device gets both zones and prefers internal (section 7's dated update). A gateway carries only agents of its own tenant and zone, and the server refuses a route claim outside that (#5578's R-6). One cluster per region inside a domain, as section 7 says (ADR-0074 D9, D10).
- **Gateway-to-gateway (decided by Nathan Dornbrook on 2026-10-30):** gateways link only inside one communication domain, a zone (internet-facing or internal) together with one organisation, over mutual TLS distribution with certificates naming both; a link across a domain is refused, and coordination across domains goes through the server (ADR-0074 D10). From ADR-0074's wave 4 this supersedes section 7b's statement that the distribution cookie is the security boundary; the cookie check stays as a boot refusal only.

### 8. PKI / CA high availability (Q8)
Collapse CA HA into the KEK problem, with the versioning/rollout gaps review surfaced *(the
"collapse into the KEK problem" framing and the first two bullets are superseded — see the Update
below)*:
- ~~**CA root key → `SecretCodec`-wrapped blob in Postgres** (ADR-0010); distributing the key reduces
  to **KEK availability**.~~ *Superseded 2026-09-23: the key stays behind `KeyProvider`.*
- **`CaStore` → Postgres**; **durable CRL numbering** via a Postgres sequence *(superseded
  2026-09-23: a table lock, not a sequence)* — but numbering alone
  is insufficient: **CRL publication becomes an explicit durable state machine** (allocate → sign →
  store → make-current) with a fencing rule, since a sequence prevents collisions yet can leave gaps
  and does not make publication atomic (`ca_store.cpp:605`).
- **Enrollment tokens + pending-agents → Postgres**, off the on-disk config files.
- **KEK is versioned.** Local `KeyProvider` file replicated at provisioning is the default, **but
  "any instance signs" holds only for an instance carrying the current KEK version** — so the design
  includes KEK **version rollout, rollback, and node-admission** semantics (an instance without the
  current version must not silently produce unverifiable material). KMS/HSM via the existing seam is
  optional (SaaS / high-security).

**Update (2026-09-23, WS-6 planning + slice 6.1).** Three points above are resolved as follows:
- **The CA root key does NOT become a `SecretCodec` blob in Postgres.** The first bullet conflicted
  with ADR-0010 Decision 6 (the CA root key stays behind `KeyProvider`; "no future store migration
  may" move it) and ADR-0053 §Secrets. ADR-0010 governs. Putting the key under the secrets KEK would
  make database + KEK sufficient to hold the CA, while saving little operationally, because the KEK
  files must be distributed to every replica anyway. WS-6 instead uses **shared key custody**: the
  CA key and KEK files are provisioned to every replica, and a replica must prove it can resolve
  every required key before it is admitted (slice 6.3, with `/readyz`).
- **`CaStore` → Postgres** was already done by ADR-0053 before WS-6 began.
- **CRL publication (slice 6.1, closes #4126)** is one Postgres transaction:
  `LOCK TABLE ca_store.ca_crl_versions IN SHARE ROW EXCLUSIVE MODE` → read `MAX(version)+1` → read
  the revoked set → sign → `INSERT` → `COMMIT` (`CaStore::publish_next_crl`). Allocate, store and
  make-current happen together at the commit ("current" is the highest committed version), a
  rollback consumes no number, so there are no gaps and no sequence is needed. The table lock is
  the fencing rule — in a different sense from §3's fencing token: there is no leadership to lose,
  because the lock and the CRL write are one transaction, so a paused publisher cannot hold a
  silently transferred right. It serialises every publisher on every replica, is released by the
  commit, and is deliberately not a leader epoch, because the operator revoke path publishes
  synchronously (the two-dispatch-planes rule). A table lock rather than the codebase's usual
  `pg_advisory_xact_lock` because it also blocks writers that do not opt in (any other INSERT into
  `ca_crl_versions`, including an older binary's during a rolling upgrade) — do not "harmonise" it
  to an advisory lock. The lock wait is bounded per transaction (`set_config('lock_timeout', …)`),
  and a process-local mutex keeps each replica to one pool connection waiting on it. Reading the
  revoked set after acquiring the lock makes each CRL a superset of the one before it; re-reading
  `ca_root`'s fingerprint under the lock stops a publish that raced a subordinate import from
  landing a CRL under the superseded issuer. The CA key is loaded before the lock is taken; only
  signing runs under it. A publish that fails (e.g. lock timeout) is healed by the leader's
  freshness pass, which republishes whenever the latest CRL's recorded `revoked_count` differs from
  the current revoked count — a count comparison, never cross-replica timestamps, which holds
  because the revoked set is append-only (`delete_issued_by()` keeps revoked rows, and a migration-v4
  row trigger rejects deleting or updating a revoked `ca_issued` row). A publisher
  frozen mid-transaction is cut off by a transaction-scoped `idle_in_transaction_session_timeout`.
- **Enrollment → Postgres** (slice 6.2) imports the existing `enrollment-tokens.cfg` /
  `pending-agents.cfg` once at first boot rather than starting fresh.

**Update (2026-09-29, slice 6.2 done — commits 97e24ec6e..a81938ada; no PR number yet).** Enrollment
tokens and pending-agent approvals are now PG-authoritative, mirroring 6.1's shape:
- **`AuthDB` migration v2** replaces the dead v1 `enrollment_tokens`/`pending_agents` tables with the
  live shape (`token_id`/`token_hash` UNIQUE, `max_uses`/`use_count` CHECK, `revoked`, `expires_at`
  NULL=never; `agent_id` UNIQUE, five-state-ready `status` CHECK) plus `auth.import_meta`. The v1 step
  is untouched — those tables never had a production writer, so there was nothing to carry.
- **File mode is deleted, not deprecated.** `AuthManager`'s `save_/load_tokens`, `save_/load_pending`,
  `reload_state` and the two in-memory maps are gone; every enrollment/pending call routes to
  `AuthDB` and fails CLOSED (a typed `StoreError`, never `accepted=false`) with no store attached —
  the case `server.cpp`'s `set_auth_db(nullptr)` at shutdown creates for an in-flight `Register`,
  mirroring the existing #3401 fail-closed-on-a-failed-dependency-call precedent (`register_agent`'s
  own fail-closed behaviour on a failed device-token revoke sweep), not a scenario #3401 itself
  tracks.
- **`consume_and_enroll` is one guarded-UPDATE transaction**: the token-use count and the
  admin-denial check happen in the SAME transaction, so a denied agent's use is rolled back rather
  than refunded (closing #1135) — the exact shape §8's original slice-6.1-era design note anticipated
  for enrollment, one transaction rather than a check-then-act pair.
- **One-time `.cfg` import**, structurally identical to 6.1's shared-custody stance: a pre-6.2
  install's `enrollment-tokens.cfg`/`pending-agents.cfg` are imported exactly once, under a dedicated
  advisory-lock key, with a per-file content-fingerprint marker stamped in the SAME transaction as the
  imported rows — never on file absence. A marker whose fingerprint matches skips (idempotent,
  including after a same-bytes restore of an already-removed/denied/revoked row — nothing is
  resurrected); a mismatched fingerprint is REFUSED, not merged (the restored-old-backup case),
  logged CRITICAL and counted, never failing boot; a genuine store error with the file present DOES
  fail boot closed. Runs from `Server::create` right after `set_auth_db`, before any listener binds —
  never from a main.cpp one-shot.
- **WS-9 evidence**: `scripts/ha/ha-enrollment-concurrent-register.sh` races concurrent Register RPCs
  from two real, separate `yuzu-server` processes against one shared max_uses=1 token — exactly one
  accepted, Postgres itself settling at `use_count=1` — the first WS-9 proof this posture holds
  across processes, not just pooled connections in one (see `docs/ha-delivery-matrix.md`'s WS-9 row).
- **Rolling-upgrade note**: stop every old-version server before starting the first 6.2 replica (a
  running old-version replica would keep writing the `.cfg` files the importer has already renamed
  aside, and its own writes would never be seen by the PG-authoritative new replicas).

### 9. SQLite tail migration (Q9)
ADR-0006 Update already mandates every server store migrate to Postgres; HA makes the remaining tail
mandatory and reprioritized. Rule: runtime-mutable state → Postgres; only idempotent external caches
may stay per-instance. **Per-store status is the live `docs/postgres-migration-ladder.md`, not this
ADR** (finding nit 2) — a point-in-time list here drifts (several named stores have already migrated),
and a workstream cannot start before its store's migration lands anyway, so sequencing self-enforces.
This ADR states the *criteria* that make a store an **HA-critical prerequisite** rather than an
enumeration:

**HA-critical criteria (any one qualifies a store for the front of the ladder):**
1. **New HA machinery lives in it** — `execution_tracker` + command-correlation (with **atomic counter
   SQL**, §5); `schedule_engine`/schedules (occurrence-claim CAS + outbox, §6); `ca_store` +
   enrollment + pending-agents (§8). These are HA-specific and named here because they don't merely
   migrate, they change shape.
2. **Runtime-mutable AND cross-instance-referenced** — a write on A that must resolve on B or dispatch
   fails: `instruction_store` (`create_definition()` on POST) **with `product_pack_store`** (an
   instruction referencing a runtime-imported pack), `tag_store` (scope resolution),
   `device_token_store` (agent auth), `baseline_store`. (`ConcurrencyManager` — deliberately deleted,
   not migrated, per ADR-1007: the "fleet-wide limits" modes it would have enforced attach only to
   catalog-only definitions with no live dispatch path. The real per-device claim table this ADR
   replaces it with lives inside `execution_tracker`'s schema, already covered by criterion 1 above.)
3. **Security/enforcement state** — divergence is a *security* bug, not cosmetic: `quarantine_store`
   (a device quarantined via A must not look healthy on B), `software_deployment_store` (destructive
   deployment actions), `policy_store` + `approval_manager`/`workflow_engine` (an approval on A must
   bind the executor on B).

Any store matching **none** of these three follows the ladder at normal priority (its divergence is
tolerable until it migrates). `runtime_config_store` / `webhook_store` sit here but **promote** the
moment a workstream shows a cross-instance correctness dependency. `runtime_config_store` is promoted for ONE key by #6086 (2026-10-23): the `dex_score_policy` document is a compare-and-set document written on one replica and read through on all (typically within 5 seconds); every other runtime-config key stays per-instance.

**NVD/CVE (`nvd_db`) — withdrawn from this list (finding 1).** NVD sync/matching moves OUT of the
server into the UCE engine (ADR-0023 / ADR-1005 Phase 7), so it is **not** a `yuzu` store to
leader-sync; its HA is an engine-tier concern (see *Deployment topology and replication axes*).

### 10. Postgres HA — agnostic server, pinned coordination connections (Q10)
- **Core stays agnostic to *how* Postgres HA is achieved** (core is the only `yuzu` client; the
  coordination connections below are core's). Failover discovery via **multi-host DSN
  + `target_session_attrs=read-write`**; also works behind a Patroni VIP / primary-following router.
  Patroni (self-managed) / managed service (SaaS) recommended, not mandated.
- **Pooler collision.** `LISTEN`/`NOTIFY` and **session-scoped** advisory locks (KEK op,
  token-rotation, the **leader lock**) require backend affinity and break behind a transaction-mode
  pooler. Yuzu's own `pg_pool` is the pool; **no external transaction-mode pooler is required or
  assumed.** The coordination connections (NOTIFY listener, leader lock, session-lock holders) are
  each a **dedicated, never-recycled, lifetime-owned connection with connection-loss fencing** —
  **not** an ordinary recycling pool lease (`pg_pool` is checkout-per-operation, `pg_pool.hpp:156`;
  a recycled connection would drop the lock). Where a deployment adds a pooler for the request path,
  it must not front these connections. *(Update 2026-12-26: `ScimStore::take_username_turn` is one
  bounded session-lock holder that is an ordinary recycling pool lease, a deliberate exception recorded
  with its conditions in ADR-0012, "Update (2026-12-26)".)*
- **Reads: primary-only by default.** Read-replica routing explicitly deferred.

### 11. Delivery — shipped HA profiles + selectable durability (Q10/Q11)
Yuzu ships Postgres, so HA Postgres is a delivery artifact we own.
- **Shipped HA-PG profile (opt-in Compose profile): Patroni + etcd + HAProxy**, containerized — the
  customer selects a profile, not a DCS project. **HAProxy-to-primary is connection routing, not
  transaction pooling** — it preserves backend affinity, compatible with §10.
- **Durability is a selectable profile, default = 3-node quorum** (1 primary + **2** sync standbys,
  `synchronous_standby_names = ANY 1 (s1,s2)`): RPO=0 while ≥1 standby is up; writes stall only if
  **both** standbys are lost (quorum lost → fail-closed by design). This replaces the earlier
  unconditional 2-node RPO=0, which stalled all writes on a single standby blip — *below* the
  single-Postgres baseline. An **async/degrade profile** (lower latency, bounded loss window) is a
  documented opt-out.

  > **Implementation note (WS-7, 2026-08).** The fail-closed-on-quorum-loss default above is realised
  > in Patroni by `synchronous_mode_strict`. Kickoff measurement found strict mode **blocks writes for
  > minutes after even a *single*-node failover** (the promoted primary waits for its surviving standby
  > to re-establish sync) — empirically at odds with §13's ~10–30 s RTO target; the two cannot both be
  > honoured today. WS-7 therefore **ships the async/degrade profile as the DEFAULT** (`YUZU_PG_SYNC_STRICT`
  > default off: RPO=0 while ≥1 standby is available — the common single-failover case — degrading to
  > async only on total standby loss), with strict fail-closed as a documented, operator-selectable
  > opt-in. Reconciling strict-mode failover timing (and asserting both behaviours in the harness) is a
  > **WS-9** item. Until then, the *shipped default* is the async profile, not the fail-closed one this
  > section describes. **"3 nodes" means 3 distinct hosts / failure domains (finding 2).** Vanilla
  Docker Compose has **no cross-host placement primitive** — it cannot pin anti-affinity across
  physical hosts — so the **single-host Compose profile delivers container/process redundancy only,
  NOT host-level HA**, and co-locating all three would quietly void the §13 RPO=0-across-host-failure
  claim. Host-level HA requires **multi-host placement** (Docker **Swarm** mode, **Kubernetes**, or
  manual multi-host provisioning); that placement is an **operator responsibility, documented
  separately** in the delivery runbook — the Compose profile alone must not be presented as
  host-HA.
- **Single-PG stays the default (non-HA) profile.** All four topologies supported: BYO-single, BYO-HA,
  shipped-single, shipped-HA.
- **Shipped operator-plane LB** in the HA profile, with **BYO-LB / VIP / DNS round-robin** supported.

> **Update (2026-10-30, ADR-0074 conflict 8; decided by Nathan Dornbrook).** The text above is kept as
> written; two facts now qualify it. (1) **The shipped default today** is the `quorum3` profile without
> strict mode (the WS-7 note above; `YUZU_PG_DURABILITY=quorum3`, `YUZU_PG_SYNC_STRICT=false` in
> `deploy/docker/ha-postgres/patroni-entrypoint.sh`): non-strict synchronous replication, where every
> commit waits for one standby while any standby is up, and replication degrades to asynchronous only
> on total standby loss. (2) **The decided default is asynchronous replication**: no commit waits for
> a standby (except a transaction ADR-0074 D13's per-store requirements make wait), and the synchronous profiles become an operator's choice. Many enterprise data-centre
> pairs are more than 2 ms apart, too far for a standby wait on every commit. The shipped default
> changes in ADR-0074's wave 6; until then it is unchanged. What a failover can then lose, and the
> requirement each store must meet in ADR-0074's wave 1 or wave 6, are in ADR-0074 D13.

### 12. Ingress / LB + health contract + MCP (Q11)
- **Scope: operator/API plane incl. MCP + streaming.** MCP behind active–active pulls MCP state into
  §4/§5, **held as core-owned durable state**: the **MCP session registry → durable (core)** and the
  **MCP replay ring → the durable outbox (core)**, exposed to presentation through a **core replay/
  session API + the core→presentation event spine** (cursor owned by core). A presentation-terminated
  MCP stream that drops resumes on a different presentation replica by re-attaching to core via
  `Last-Event-ID` — presentation never touches the Postgres ring directly. `StreamBudget` stays a
  per-**presentation-replica** cap (it bounds held-open connections at the termination point). **This
  move inherits, not supersedes, the ADR-1005 execution-plan Decision 15
  pre-commitments (a)–(k) (finding 5)** — principal-bound sessions, live credential revalidation on
  resume, bounded rings, honest replay-gap signalling, pin lifecycle (incl. the open pin-lifecycle
  item), and the shared `StreamBudget` — which the in-memory design shipped; the durable
  implementation must carry every one of them forward.
- **Health contract, per tier:** `/livez` (alive — restart) vs `/readyz` (ready — stop routing to me).
  **Presentation `/readyz`** gates the **operator LB**; **core `/readyz`** gates **presentation→core
  routing** and must go red when core cannot reach `yuzu` (ADR-0031: an LB/router must never be green
  while core is down, or it routes to a surface that cannot serve). **Draining:** fail `/readyz`, let
  the fronting layer drain, then stop.
- **BYO-LB documentation deliverable:** no idle-timeout on held-open SSE/MCP streams; no response
  buffering; health targets `/readyz`; draining; optional stickiness (locality only); TLS stance.
  Owned by `docs-writer` + `release-deploy`.

**Update (2026-09-24, WS-8 readyz — monolith).** The monolith's single `/readyz` plays the core role and
is what the operator LB targets (the tier split is a no-op until ADR-1005's split lands, §1c). Two
gaps closed:
- **"Red when core cannot reach `yuzu`" is now true at runtime.** Every store's `is_open()` is latched
  at construction (#3061) and the pool's connect breaker arms only on a failed *new* connect, so
  `/readyz` used to stay green through an outage. A dedicated-connection probe
  (`PgReachabilityProbe`, never a pool lease) now feeds a gating `pg_reachable` row: not ready after
  two failed probes, immediately on reaching a server that refuses writes (`pg_is_in_recovery()` or
  `transaction_read_only` — core is the sole writer, so a replica pointed at a standby, or at a primary
  in read-only mode, cannot serve), or after 15 s without a success. Every libpq socket wait runs under a
  client-side deadline via the non-blocking API (a host-name lookup is bounded by the system
  resolver instead), because a blocking query against a frozen backend was
  measured at 101 s; libpq walks a multi-host DSN itself with the pool's exact connection parameters, and the
  probe only gives each host its own deadline (the pool's effective `connect_timeout`, timed as the
  linked libpq's blocking connect times it),
  restarting the walk over the untried hosts when one goes silent — and not moving on at all when that
  timeout is unlimited, because the pool does not either (libpq's non-blocking
  connect never advances past a silent host); and a read-only answer drops the
  connection so the next probe re-resolves, rather than staying on a standby that a proxy, DNS name
  or read-any port routed a new connection to. Consequence, accepted: a Postgres failover
  turns **every** replica red for the failover window — truthful, since nothing can serve writes.
  Leadership is deliberately not a readiness condition, and neither is the elector being open (#4014):
  a replica that cannot lead is a ready follower that still serves every operator-synchronous path, so
  gating it out would evict a working replica from the load balancer. The pause of the leader-only passes
  is surfaced by the `yuzu_server_leader_*` series and `YuzuLeaderNoLeader`, which are therefore not optional.
- **Multi-host DSNs.** libpq walks the host list for the probe exactly as for the pool (order, which
  failures move on and which end the attempt, the pool's connection parameters), so the probe
  measures the host the pool reaches — every re-implementation of that walk diverged (governance
  rounds 2–5); and a multi-host DSN must carry
  `target_session_attrs=read-write` (added when absent, a weaker value refuses boot) and may not set
  `load_balance_hosts` (refused at boot: the pool would shuffle per connection while the probe holds one),
  because without
  it libpq puts pool connections on standbys that no single probe connection can observe. Residual: the
  pool does not re-validate connections it holds, so a server that turns read-only in place (without the
  restart a demotion implies, or behind a per-node pooler that keeps server connections open) keeps
  failing those connections. `/readyz` goes red too when a new connection reaches that server; it stays
  green only when a new connection reaches a different, writable host.
- **The contract, and a freeze (governance round 9, architecture review adopted by the operator).**
  Nine review rounds each found a new divergence between the probe and the pool, all one class: the pool
  holds N connections opened at N moments under N resolved settings and never re-validates them, so no
  single probe connection can represent them. The promise is therefore stated precisely:
  `pg_reachable` is a one-session signal — red when the probe's most recent connect, made with the pool's
  own parameters (a single host capped at 5 s), could not establish a session to a server that accepts
  writes, or when the probe's held session stops answering or turns read-only. It keeps a healthy session
  open, so it does not observe the pool's other held connections, nor anything that changed after the
  probe last connected. Named residuals: held pool connections to a server demoted in place (#4942);
  anything that changes whether a new connection would succeed — service-file/environment edits, a
  password rotation or expiry, a pg_hba or certificate change — until the probe's next reconnect (#4956);
  a multi-address host name with one silent address (#4954); `max_connections` exhaustion (#4943); and,
  accepted and untracked, timing — about ±1 s against the pool's connect, a single host capped at 5 s
  (red-only). Freeze rule: no further emulation of libpq/pool behaviour in
  the probe; a newly found divergence is an issue against this contract unless it produces a false green
  for a fresh connect on a single-endpoint or read-write multi-host DSN, which stays blocking. The durable
  fix for held connections is pool-side (validate on acquire / maximum lifetime), not more probe
  emulation.
- **Draining.** `--shutdown-drain-seconds` (0–60, default 0) holds the listener open after `/readyz`
  turns `503 draining`, so the fronting layer drains before the socket closes.
The BYO-LB documentation deliverable above remains open (P2, not in the safe-to-scale gate).

**Decision (2026-09-26, #4943 + #4944 — the two whole-tier-eviction shapes).** Both were recorded by the
WS-8 governance run as decisions to take before a second replica fronts a load balancer, because each can
red every replica at once while the database still serves. Both are decided on one principle, already
applied to the store rows above: **a shared-substrate condition must not drive per-replica eviction** —
moving traffic to another replica of the same database cannot help, and taking the whole tier out of a
fail-closed LB turns a degradation into an outage.

- **#4943 — the probe is the connection refused first at `max_connections`.** Decided: the probe stays
  pool-faithful and the *substrate* is sized and protected; no probe-only privilege, no 53300 special case.
  (a) A reserved slot for the probe alone is rejected: it would connect as a different role from the pool,
  which is precisely the false green the contract above forbids (probe ready while fresh pool connects are
  refused). (b) A distinct non-gating reason for 53300 is rejected: libpq exposes no SQLSTATE for a
  connection-phase failure (only message text, whose format depends on verbosity), so it would mean
  matching localisable server messages — the emulation the freeze rule forbids. (c) The server's footprint
  is static and small — `pool_size + 2` per replica (the pool is hard-capped, one leader-election
  connection, one probe; no other connect site) — so `max_connections ≥ N × (pool_size + 2) +
  superuser_reserved_connections + every other client` makes self-exhaustion impossible; the runbook
  states that formula. (d) Foreign clients are kept out of the server's share with a Postgres mechanism that
  keeps probe/pool fidelity: the shipped images set `reserved_connections` (default 40, env
  `YUZU_PG_RESERVED_CONNECTIONS`, PG 16+) and grant `pg_use_reserved_connections` to the app role, so the
  pool **and** the probe draw from the same reserve ahead of a backup job or an ad-hoc `psql` — the app is
  privileged over other clients, not the probe over the pool. Both scripts refuse to boot if
  `YUZU_PG_RESERVED_CONNECTIONS` reaches `max_connections − superuser_reserved_connections` (Gate 2 finding
  #1, added in the same PR before merge) — that value would leave zero ordinary slots any non-privileged
  client could ever use, not merely under load, which is a self-inflicted version of the exact failure this
  decision closes. WS-9 scenario N reproduces both halves:
  with every unreserved slot held by foreign sessions, a killed probe backend reconnects into the reserve
  and `/readyz` stays 200; with the grant revoked the same kill leaves the probe refused and `/readyz` reads
  `503 unreachable` — the failure the default prevents. Accepted residual: exhaustion by other *privileged*
  clients reds a replica on its next probe reconnect, truthfully (its fresh pool connects fail too); in
  steady state the probe holds its slot and reconnects only after a failure, so this is uncorrelated across
  replicas outside a failover, during which every replica is red by design anyway.
- **#4944 — Postgres overload flaps every replica together.** Decided: **no server-side hysteresis**; the
  rule stays 2 s query deadline / 2 consecutive failures / 15 s stale / one success recovers, and the LB's
  `healthy_threshold` is the anti-flap lever, with recommended values in the runbook (`interval 5 s,
  unhealthy 2, healthy 3`: eviction needs ≥ 10 s continuously red, so a single stall never evicts;
  re-admission needs ≥ 15 s continuously green, so a marginal database does not re-enter and drop out
  every few seconds, which is what turns slowness into a reconnect storm). The considered alternative — a
  query *timeout* as a "slow, not unreachable" class that does not strike and is caught only by the 15 s
  stale backstop — moves the threshold (about 6 s → 15 s) without adding hysteresis: sustained overload
  still reds and still flaps, and frozen-primary detection slows from ~11 s to 15 s. A second knob set on
  the server would stack on the LB's (the Q5 decision that the constants are not flags stands). Sustained
  overload taking the tier red is accepted as **truthful**: a one-row, no-table `SELECT` that misses a 2 s
  deadline twice in four seconds means the database cannot serve real operator requests within their
  deadlines either (session validate plus an audit write on nearly every request), and a frozen backend is
  indistinguishable from it client-side without more emulation. Operators are told to check their LB's
  all-unhealthy behaviour (route-anyway vs fail-closed) in the runbook now rather than waiting for the P2
  BYO-LB document. WS-9 scenarios L (CPU-starved primary under load: red while starved, back within one
  probe of lifting the limit) and M (a 3 s stall never reds) demonstrate the chosen behaviour.

### 13. HA guarantees — RTO/RPO (Q12)
Proposed targets for the team to ratify:
- **Presentation-replica loss:** RTO ≈ 0 (operator LB removes it on `/readyz`; sessions/streams are
  durable/relayed, so a client reconnects to a surviving presentation replica).
- **Core-replica loss:** RTO ≈ 0 for request-serving (presentation→core routing drops the dead core
  replica on core `/readyz`) plus the leadership re-election gap for background work (§6); in-flight
  commands re-drive from the outbox. Note the operator LB removing a *presentation* replica does **not**
  repair a *core* outage — those are distinct readiness signals.
- **Postgres-primary failover:** RTO = failover time (Patroni ~10–30s). **RPO = 0 while the
  synchronous-commit quorum holds** (default 3-node profile, §11); the guarantee is
  "no acknowledged-write loss while quorum exists," **not** "writes always available" — quorum loss
  blocks writes deliberately. Async profile is a documented opt-out with a bounded loss window.

> **Update (2026-10-30, ADR-0074 conflict 8; decided by Nathan Dornbrook).** The Postgres-primary
> bullet above is kept as written. RPO zero for acknowledged writes is no longer a target: with the
> decided asynchronous default (the update at the end of §11), a failover can lose writes the old
> primary acknowledged but had not yet sent to the promoted standby. That loss is an accepted risk
> (ADR-0074, Accepted risks), and each store must meet the requirement ADR-0074 D13 sets for it. This
> decision does not change the RTO targets above. Asynchronous replication is the decided default (it ships in
> ADR-0074's wave 6), not an opt-out; ADR-0074 sets no bound on its loss window beyond the failover
> tool's lag cap, which its wave 6 sets deliberately (ADR-0074 D13).

### 14. Testing — failover harness (Q12)
A **failover test harness** stands up the Patroni+etcd+HAProxy stack and **injects a primary kill
mid-test**, asserting: pool reconnects to the promoted primary; **operator sessions survive** (§4);
**leader re-elects with no double-dispatch under a fencing-token check** (§6); **outbox re-drive is
effectively-once at the receiver** (§5/§6); NOTIFY listeners **cursor-poll forward** and lose no
committed events (§5); in-flight commands re-drive (§7); **directory re-home races do not lose or
duplicate** (§7). It must also cover **standby loss** (quorum-degrade behavior, §11). Owned by
`build-ci` + `release-deploy`; scenarios by `chaos-injector`.

> **Update (2026-10-30, ADR-0074 conflict 8).** The standby-loss scenario above applies to every profile; on the
> synchronous profiles it also covers quorum-degrade. Under the decided asynchronous default, the harness also runs a failover that
> loses acknowledged writes, against the per-store requirements in ADR-0074 D13. On that failover the
> assertions above (sessions survive, no committed event lost, no double-dispatch) hold only as far as
> those requirements make them hold.

## Decomposition into child workstreams

This ADR records the model and principles. Each area becomes a child ADR/issue:

0. **WS-0 — Durable agent-side command idempotency + outcome replay (prerequisite).** Replace the
   in-memory `dedup_current_`/`dedup_previous_` (cleared on reconnect, `agent.cpp:2484`) with a durable
   per-agent store keyed on `command_id` that **both** suppresses re-execution **and replays the stored
   terminal outcome** on a duplicate (today a dup returns a bare `REJECTED`, `agent.cpp:2497`, losing
   the original result when the first ack was lost). **Gates the end-to-end guarantee of WS-1/WS-3** —
   the server outbox is meaningless if the receiver forgets, and effectively-once is only "effect-once,
   result-maybe-lost" without outcome replay.
1. **Server-plane state → Postgres** — sessions (§4), execution/correlation with atomic counters (§5),
   the HA-critical store subset incl. quarantine + software-deployment + product-pack (§9).
2. **Durable event outbox + NOTIFY fan-out** (§5), the **core→presentation event spine** (a versioned,
   resumable SSE/gRPC stream core exposes so DB-less presentation can relay events — an ADR-0031
   prerequisite, not optional), and **MCP session/replay durability** (§12).
3. **Coordination seam** — fenced `LeaderElector` + signal channel with reconnect cursor-poll (§3);
   the **leader + transactional-outbox + receiver-idempotency** worker refactor incl. policy
   remediation (§6).
4. **Gateway routing + multi-cluster topology** — fenced agent→cluster directory **and net-new
   distributed intra-cluster agent→node routing** (§7).
5. **Shared agent presence / health / scope population** (§7a).
6. **PKI/CA HA** — shared CA key custody + node admission (not `SecretCodec`; §8 Update
   2026-09-23), CRL publication state machine, KEK versioning/rollout, enrollment to PG (§8).
7. **HA-PG delivery** — Patroni+etcd+HAProxy profile with **selectable durability (3-node quorum
   default)** + operator-plane LB (§11). *(Update 2026-10-30: the decided default becomes asynchronous; ADR-0074 conflict 8, §11 update.)*
8. **Health contract + BYO-LB doc** (§12).
9. **Failover test harness** incl. quorum-degrade + re-home-race cases (§14).
10. **Background-job replica-safety classification (finding 4).** Active–active means every *existing*
    wall-clock retention/reaper pass inherits the clock-guard **SINGLE-WRITER** rule (shared reading +
    anomaly-dedup rows under an ADR-0012 advisory lock), not just the new event outbox. Classify every
    background job as **fenced-leader-only**, **independently replica-safe**, or **disabled-until-fixed**;
    bring the #2508 not-yet-compliant passes (`app_perf_*`, `PreflightRunStore`, `DeploymentRunStore`,
    and the `concurrency_claims` stale-claim reconciler added by ADR-1007 — clock-guard-compliant on
    all seven parts, including a persisted anchor and dedup fact-set in `retention_meta` across
    restarts [part 2], but not yet SINGLE-WRITER-safe: it has no `pg_advisory_lock`/
    `pg_try_advisory_lock` around its shared read-decide-write sequence, unlike `audit_store.cpp`'s
    `pg_try_advisory_xact_lock('audit_store:reap')` — a materially smaller gap than the other three
    siblings here, which issue bare wall-clock deletes with no clock-guard shape at all)
    to the guarded shape *before* a second replica exists. HA turns that backlog into a correctness
    prerequisite. **Deliverable is a checked-in, exhaustive background-job table** (job → one of
    fenced-leader-only / independently-replica-safe / disabled-until-fixed) kept in the tree and
    CI-auditable — not just the classifying principle, so a newly-added job cannot silently escape
    classification (nit).

## Consequences

- The `NOTIFY` + session-advisory-lock + leader-lock design **precludes a transaction-mode pooler on
  the coordination connections**, and those connections must be dedicated and never-recycled.
- The SQLite→Postgres tail migration is **on the critical path**, now including the enforcement stores.
- HA deployments **require the gateway** and take on **net-new distributed intra-cluster routing** and
  **shared presence state** — the honestly-priced cost of gateway-fronting.
- We take on **operating a shipped HA-PG stack** (Patroni/etcd/HAProxy) with a **3-node quorum**
  default footprint. *(Update 2026-10-30: the decided default becomes asynchronous; ADR-0074 conflict 8, §11 update.)*
- We accept a **session-expiry monotonicity regression** on the DB host in exchange for shareable
  durable sessions (§4).
- The **effectively-once** guarantee is contingent on **WS-0** (durable agent dedup); until it lands
  the guarantee is at-least-once across an agent reconnect (§6, *Guarantees*).
- Two **routed-concern rows are superseded** and must be edited in the same change: the AuthDB
  "sessions in-memory only" row and the clock-guarded-retention "NOT the `auth_db` session sweep"
  carve-out (§4). The session sweep joins the clock-guarded set.
- **Engine-tier availability is a separate axis** from `yuzu`-database availability; NVD/CVE HA is an
  engine concern, not a server-store concern (*Deployment topology*, §9).

## Supersedes

- `docs/operations/disaster-recovery.md` (active-passive / NFS / SQLite-Litestream — pre-Postgres).
- `docs/operations/capacity-planning.md` "Yuzu is single-server by design (SQLite)".
- The **AuthDB routed-concern row** clause "Sessions are in-memory-only — no durable session surface
  on this store" (§4).
- The **clock-guarded-retention routed-concern** carve-out excluding the `auth_db` session sweep as
  "immune by construction" — no longer true once sessions are durable wall-clock rows (§4).

## Deferred / out of scope

- **Read-replica query routing** (§10) — later, opt-in, per-query-class.
- **Second coordination backend** (Redis/NATS) (§3) — built only when SaaS scale demands it.
- **Cross-zone agent failover** (§7) — deliberately not offered. *Update (2026-10-30, ADR-0074 D9):
  offered for roaming devices within their own tenant only; see the dated update in §7.*
- **Finer intra-zone gateway sharding** (§7) — handled by adding nodes.

## Review findings incorporated — round 1 (pre-open)

Both reviewers verified the ADR's factual predicates (SQLite tail, in-process maps, `crl_publish_mu_`,
the DeploymentEngine claim-CAS, gateway replay) and the "no new SPOF" argument as **correct**, and
judged the direction sound. Blocking corrections folded in above:

- **Intra-cluster routing is net-new, not free** (`pg` is broadcast-only; per-agent is node-local
  ETS) — §2 re-priced, §7 corrected, workstream 4 re-scoped.
- **Routing directory fenced** with connection-epoch/lease + CAS register/deregister — §7.
- **`AgentRegistry` presence/scope-population is shared state**, a new workstream — §7a.
- **Exactly-once replaced by transactional-outbox + claim-before-side-effect + receiver idempotency**;
  policy remediation redesigned — §6, *Guarantees*.
- **RPO=0 made a selectable profile with a 3-node quorum default** (single standby loss no longer
  stalls writes) — §11/§13.
- **Session move owns its reversal**; false "better by construction" dropped; wall-clock regression on
  elevation/step-up mitigated — §4.
- **Coordination connections dedicated/never-recycled; leader fencing token in the claim txn** —
  §6/§10.
- **NOTIFY reconnect cursor-poll + outbox atomicity** made invariants — §5.
- **`quarantine_store`, `software_deployment_store`, `product_pack_store` promoted to HA-critical**;
  atomic-counter rule added — §9/§5.
- **CRL publication state machine + KEK versioning/rollout** — §8.

## Review findings incorporated — round 2 (PR #3320)

The `CHANGES_REQUESTED` review (findings verified against `origin/dev`) is addressed above:

1. **Topology reconciled with ADR-0031/0032/0033 + NVD pulled out of the server.** New *Deployment
   topology and replication axes* section defines presentation / core / gateway / engine as separate
   replication axes with distinct databases; "Server tier" reconciled with the three-binary model
   (LB-vs-tier boundary refined further in round 3); NVD moved to the engine tier and withdrawn from §9.
2. **Durable agent-side idempotency made an explicit prerequisite (WS-0)**, since today's agent dedup
   is in-memory and cleared on reconnect (`agent.cpp:2484`) — the effectively-once claim no longer
   assumes it.
3. **Fencing token made explicit** — a monotonic leader epoch checked in the claim transaction, §3/§6.
4. **Superseded invariant docs listed** (AuthDB in-memory-sessions row; clock-guard `auth_db`-sweep
   carve-out), and a new **WS-10** classifies every background job for replica-safety and brings the
   #2508 wall-clock passes to the clock-guard shape before a second replica exists.
5. **§12 states it inherits** ADR-1005 Decision 15 pre-commitments (a)–(k), not supersedes them.
6. **Code-level obligations wired into the workstreams** — WS-3 threads `dispatch_fn`'s discarded
   `sent_count` and preserves the "don't burn a capped retry on a failed dispatch" reason
   (`policy_evaluator.cpp:281`); WS-4 makes `gateway_node` *converge* rather than depend on a single
   `NotifyStreamStatus`.
- **Nits:** 3-node quorum pinned to distinct hosts/failure domains (§11); §9 now cites the live
  migration ladder instead of a drifting store list.

## Review findings incorporated — round 3 (PR #3320)

Second `CHANGES_REQUESTED` pass, tightly scoped; all four + the nit addressed:

1. **LB fronts presentation, not core.** The topology section and the `Server tier` glossary term are
   corrected: presentation terminates HTTP/SSE/MCP and fronts the operator-plane LB (ADR-0031); core
   is the API authority / sole `yuzu`-writer / coordination owner **behind** presentation. "Server
   tier" = presentation + core as two axes. This also reconciles with Context §2 ("presentation scales
   horizontally").
2. **Compose ≠ host HA.** §11 no longer claims the Compose profile "pins anti-affinity" — plain
   Compose has no cross-host placement; the single-host profile gives container/process redundancy
   only, and host-level HA requires Swarm/Kubernetes/manual multi-host placement, an operator
   responsibility documented separately.
3. **Gateway does not dedup.** *Guarantees* and §6 now say the **agent** dedups at the true endpoint
   (verified `yuzu_gw_agent.erl` forwards unconditionally); gateway-side dedup is an optional future
   optimization, not a claimed property.
4. **Citations corrected at this commit:** discarded dispatch return is
   `PolicyEvaluator::dispatch_instruction` (`policy_evaluator.cpp:281`); the `gateway_node` populate is
   `GatewayUpstreamServiceImpl::NotifyStreamStatus` → `set_gateway_node` (`:637`/`:660`) — cited by
   symbol to resist drift.
- **Nit:** WS-10's deliverable is now an explicit **checked-in, CI-auditable background-job table**, not
  just the classifying principle.

## Review findings incorporated — round 4 (self-review before push)

A `gpt-5.6-sol` adversarial pass on the round-3 edits (run before pushing) caught that the
LB-fronts-presentation correction had not been *propagated* — several sections still assigned
core-only work to the DB-less presentation tier. Fixed:

- **Boundary rule added** to the topology section: only **core** touches `yuzu` (reads/writes,
  `LISTEN`/`NOTIFY`, locks, outbox, **session validation**); **presentation is DB-less** and reaches
  durable state only through core's API + a **core→presentation event spine**. This governs every
  section.
- **§5** — the outbox is `LISTEN`ed/polled by **core**, which re-publishes onto the event spine;
  presentation relays, never reads `yuzu`. **§4** — core validates sessions; presentation forwards the
  credential. **§12** — MCP session/replay is core-owned durable state exposed via a core replay API;
  cursor owned by core; `StreamBudget` is a per-presentation-replica cap. **§7a** — presence read by
  every core replica. **§7 southbound** — gateway gRPC terminates on a **core** service endpoint,
  distinct from the operator LB.
- **Effectively-once deepened (new finding):** a duplicate returns bare `REJECTED` (`agent.cpp:2497`),
  which suppresses re-execution but **loses the original result** if the first ack was lost — so **WS-0
  must retain and replay the terminal outcome**, else the honest guarantee is "effect-once,
  result-maybe-lost." Reflected in *Guarantees*, §6, WS-0.
- **Health split by tier** (§12/§13): presentation `/readyz` gates the operator LB; core `/readyz`
  gates presentation→core routing; a presentation removal does not repair a core outage.
- **WS-2** now names the **core→presentation event spine** as an ADR-0031 prerequisite.
- Wording: "gateway forwards **transparently (unconditionally)**" (not "idempotently"); coordination
  language qualified to **core** (§6/§10, `CONTEXT.md`); stale round-2 citation/phrasing corrected.

## Leader-election standing invariants

The canonical full statement of these catastrophic-if-violated invariants. The always-loaded routed-concern table carries only a compressed trigger for them.

**Fenced leader election — `LeaderElector` + the singleton-loop gate (WS-3, ADR-2002 §3/§6/§10).** A COORDINATION concern parked here for the per-file ceiling; `security-guardian` territory as fenced leadership stops a second replica DOUBLE-DISPATCHING destructive commands. CATASTROPHIC: (1) `is_leader()` is the ATTEMPT gate ONLY — the guarantee against a paused ex-leader is the monotonic-epoch `epoch_fence_sql()` predicate embedded in a LEADER-DRIVEN claim's WRITE (slice 3.3's command outbox), NEVER a cached "I am leader" bool (§6); the operator-synchronous remediation claim (slice 3.4) uses its OWN guarded CAS in `PolicyStore`, never this epoch (clause 3). (2) The runtime loop gate MUST consume WS-10's `background_jobs.hpp` classification via `background_job_class()`/`leader_gate_permits` — never a second "which loops are leader-only" list. Only `FencedLeaderOnly` consults the elector; `DisabledUntilFixed` → runs (held back by the DEPLOYMENT safe-to-scale gate — denying it silently disables a live single-replica pass). (3) NEVER epoch-fence an operator-SYNCHRONOUS path, INCLUDING a shared sub-pass its COMPLETION depends on (two-dispatch-planes rule) — gate the background tick site, not the shared primitive: the CRL background re-publish is gated, the operator-revoke publish is not; `PolicyEvaluator::tick` gates ONLY `dispatch_due` while `collect_ready` (the only path that matures an operator record to a verdict) runs per-replica — gating the whole `tick` stranded remediations as `fixing` forever (PR #4134). (4) The elector owns ONE dedicated, never-recycled connection (§10), never a pooled / txn-mode-pooler lease; `is_leader()`/`epoch()` are LOCK-FREE reads so a stalled probe never blocks a worker tick (#4013). `quarantine_reconciler.tick` MUST be reclassified stream-partitioned at WS-4 (#4119). (5) **Epoch = `GREATEST((GREATEST(tl, prev>>32) << 32) + nextval(seq), prev + 1)` (#6535)** — never a bare sequence, a floor without the timeline, or `pg_control_checkpoint()` for the timeline (it lags a promotion; read `pg_walfile_name(pg_current_wal_lsn())` INSIDE the mint); pack with `+`. Not-covered list: ADR-2002 §3 Update (2026-11-01); never restate as covered.
