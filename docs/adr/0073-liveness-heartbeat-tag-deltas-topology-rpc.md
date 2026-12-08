# ADR-0073: A liveness-only heartbeat over an opaque gateway relay: status tags as deltas, topology on its own RPC, registration replay by ids

- **Status:** Proposed
- **Date:** 2026-10-29. First drafted 2026-10-26; revised 2026-10-29 for ADR-0074 and the merged PR #5695; the owner's decisions of 2026-11-03 recorded in ADR-0074 folded in 2026-11-16.
- **Authors:** Nathan Dornbrook (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** Nathan Dornbrook. Owner rulings of 2026-10-26:
  - adopt the architect's heartbeat/topology split;
  - no backward compatibility;
  - jitter everything;
  - fold the status-tag shrink into this ADR;
  - the gateway is an opaque relay. As reworded on 2026-10-28 for both this ADR and ADR-0074, and
    decided in ADR-0074 Conflict 5 on 2026-10-29: the gateway keeps **no per-agent state beyond the
    connection**. Fleet-level state that any gateway
    could rebuild (ADR-0074's cached CRL, drain flag, gateway list and cluster membership) is allowed;
  - fold in S1: registration replay by ids only;
  - retire the gateway management reads `ListAgents`, `GetAgent` and `QueryInventory` (D14);
  - no proto subtraction: "proto subtractions are breaking, so we should just not use the field, not
    remove it from the protobufs" (recorded in #6555 and enforced by `proto/buf.yaml`).

  The reviewers this ADR routes to are listed under *Routed concerns*.
- **Amends:**
  - `docs/fleet-viz-invariants.md` "Push-ingestion invariants — PR 10" (D6: evict-on-disconnect
    becomes retain-on-disconnect; the legacy heartbeat-body path is removed, D10). That section is
    the only design record for the current topology vehicle, which arrived in `ba7e34a8d`
    (2026-05-12, merged in PR #1032) with no ADR.
  - ADR-2002 (Accepted) WS-4: the gateway's circuit-recovery replay of the stored `RegisterRequest`
    through `ProxyRegister` becomes an id-only `ProxyReattach` (D14); the ProxyRegister replay
    branch stays only for the `NO_RECORD` re-registration.

  Both carry an "Amendment pending: ADR-0073" banner from this PR, removed when this ADR is
  Accepted and the amended text is rewritten (*Docs to update*).
- **Related:**
  - ADR-0074 (`0074-gateway-transport-security-and-topology.md`, PR #6703): its D14 sets the gateway
    budget this ADR is measured against, its D5 decides which messages are signed, and its Conflicts
    items 4 and 5 are resolved by this revision.
  - ADR-0016 (`0016-agent-daily-sync-framework.md`): its "cost tracks change" principle, not its
    transport.
  - ADR-0021 Decision 5: built-in schedules become Reflexes.
  - ADR-0069: the owned gRPC gateway over Cowboy and gun (PR #5695, merged).
  - ADR-2002: the stuck heartbeat-batch incident, WS-0 command dedup, and WS-4 route adoption.
  - ADR-0034: held-open connection scaling.
  - ADR-0066: gRPC stays the transport.
- **Depends on:** ADR-0074 (PR #6703) being ratified, for the budget (D14) and the signing scope (D5).
  Every code reference below is cited at `origin/dev` `51f08447d`, which includes PR #5695 and the
  TAR-to-Echo plugin rename. Line numbers ("about l.N") are approximate and drift; the file and
  symbol names are authoritative.

## Decision

The numbered items summarise the decision. They do not map one-to-one onto the detail sections
D1-D16; each item names the D-sections that hold its detail, and terms such as `diverged` and
`no_base` are defined where they are first used there (D3).

1. **The heartbeat becomes a liveness message.** It carries `session_id`, `sent_at`, a
   `StatusTags` delta serialized into an **opaque `bytes` field** the gateway never decodes (D2),
   and a ~50-byte `TopologyDigest` (D5).
   - "Liveness-only", here and in the title, means no bulk body. The heartbeat still carries
     liveness plus state-tag deltas and a topology digest. That state content, and the topology
     report, are signed by the agent from ADR-0074 wave 2 (owner decision, 2026-10-30; D16); the
     liveness fields stay unsigned.
   - `fleet_snapshot_json` (field 4) is **no longer used**.
   - The flat `status_tags` map (field 3) is **no longer used** either. It is replaced, not extended.
   - Both stay in the proto, marked `[deprecated = true]` with a comment naming ADR-0073 (D15). The
     agent stops populating them and every receiver ignores them. Nothing parses the old fields and
     nothing falls back to them.
2. **Status tags are split by how they change** (D1).
   - **Six interval tags** (`yuzu.perf_*`, `yuzu.net_*`) are measured over each heartbeat interval.
     They are sent **whole on every beat** with replace semantics, exactly as today.
   - Every other tag is **state**. Register sends the full state set, and each heartbeat sends only
     the state tags that changed since the last acknowledged beat, plus explicit removals and a
     digest of the agent's full state set.
3. **The server detects divergence on every heartbeat.** It recomputes the state-set digest over its
   merged view after applying the delta, using one shared, pure function (D3). If the digests
   differ, or the server has no base, it asks for the full set.
4. **The topology body moves to a new unary RPC, `AgentService.ReportTopology`**, proxied by the
   gateway as `GatewayUpstream.ProxyTopology`. It is sent when the topology digest changes, when a
   jittered 15-minute floor expires, at agent start, or on server request (D5-D7).
5. **The server derives topology liveness from the heartbeat's digest**, not from body arrival. The
   90 s stale rule keeps its meaning, keyed on server receipt of any heartbeat carrying the digest,
   and the 300 s IP-claim reclaim keeps its meaning, keyed on a *confirming heartbeat*, one whose
   digest equals the stored body's (D6).
6. **One resync mechanism serves both: a system-only reserved Subscribe command, `__resync__`**
   (actions `tags` and `topology`). It is rate-limited at the server, and the gateway relays it like
   any other command (D8).
7. **The gateway is an opaque relay for everything this ADR introduces** (D4):
   - no per-agent state beyond the connection;
   - no parsing, validation or composition of tag deltas or digests;
   - heartbeat-buffer coalescing is keep-newest over whole heartbeats;
   - it retains **less** than before: with D14 it no longer keeps the RegisterRequest at all.

   The existing gateway tag checks move to the server, so the gateway does *less* than today.
8. **Everything periodic is jittered and nothing is clock-aligned** (D9).
9. **The fleet-wide pull paths go away** (D10):
   - the server's legacy `echo.fleet_snapshot` dispatch fetcher;
   - the gateway heartbeat buffer's snapshot handling.
10. **The topology pump stays an agent-core thread**, made tunable and disableable now. Converting
    it to an ADR-0021 Reflex is deferred (D11).
11. **Server-pull when `/viz` is viewed is not adopted** (D12).
12. **The gateway no longer keeps the RegisterRequest** (D14). Today it holds it three times. When it
    replays a registration (the server reported sessions it does not know, or an owner restarted; an
    upstream reconnect alone replays nothing since PR #5695), it sends **ids only**: a new
    `GatewayUpstream.ProxyReattach{agent_id, session_id, observed_peer}`.
    - The server rebuilds the session from a new durable, born-on-Postgres
      `AgentRegistrationStore`, written at every successful registration.
    - If that record is missing or unreadable, the gateway closes the agent's stream and the agent
      registers again on its own.
    - Enrollment tokens are no longer retained in gateway memory. A Register's token still passes
      through the gateway transiently, while the request is decoded and forwarded.
13. **Every new timer is jittered through one shared pure helper** (D9). The agent's reconnect
    backoff already is (decorrelated jitter, `reconnect_backoff.hpp`, #5990) and is not changed here.
14. **No proto subtraction; deprecate and ignore** (owner ruling 2026-10-26). A field, RPC or message
    this ADR retires stays in the `.proto`: fields are marked `[deprecated = true]`, RPCs and messages
    `option deprecated = true;`, each with a comment naming ADR-0073. Senders stop populating them
    and receivers ignore them; a retired RPC answers `UNIMPLEMENTED`. Additions are unaffected.

This ruling governs the proto schema only. It does not restore support for old agents: the
no-back-compat stance on behaviour stands, and an old agent's deprecated fields are ignored, not
honoured.

**Upgrade consequence, stated plainly: server, gateways and agents must be upgraded together.** This
is a wire break in both directions. An agent older than this release sends a heartbeat whose fields
3 and 4 the new server ignores. **It contributes no status tags at all**, so for that agent the
following stop:
- every fleet gauge;
- DEX performance and network quality;
- Spark and Guardian health;
- Guardian generation reconcile;
- dedup and OTA telemetry;
- topology.

It still counts as connected and still receives commands.

The consequences are not confined to one maintenance window. They last for the whole agent
rollout, which on a large fleet is days or weeks, not the hour in which the server and gateways
move:
- **Alerts on those agents go silent rather than fire.** The fleet gauges are absent-not-zero, so an
  un-upgraded agent simply drops out of every `yuzu_fleet_*` series and out of every alert computed
  from them. A Guardian, Spark, dedup, OTA or network condition on such an agent raises nothing.
- **Guardian generation re-push to those agents stops.** The reconcile reads
  `yuzu.guardian_generation` from the agent's state tags (D3), and an un-upgraded agent has none, so a
  policy change made during the rollout is never re-pushed to an agent that missed it.
- Even `yuzu_fleet_agents_by_version` omits them, because it is built from the `yuzu.agent_version`
  tag. The un-upgraded agents are counted by a gauge of their own (D13) and listed by the
  registration-time version that MCP `list_agents` reports.

The recommended practice, stated in *Upgrade (breaking)* below and carried into the new
`docs/user-manual/upgrading.md` section: roll agents out in
short stages right after the server and gateways, and pause Guardian policy changes until the last
stage is done.

An upgraded agent behind an old server or gateway has its tags and topology ignored the same way.
Between an agent and the server, command dispatch, responses, inventory and liveness are unaffected
in either direction. Between a gateway and the server they are not: a new gateway in front of an old
server cannot reattach its agents after a server restart (the old server has no `ProxyReattach`),
so those agents have no installed session there until they reconnect. The upgrade order (server,
then gateways) never creates that pairing, and a rollback must not either (*Upgrade (breaking)*).

## Context

### What the heartbeat carries today

`HeartbeatRequest` (`proto/yuzu/agent/v1/agent.proto:138-161`) carries `session_id`, `sent_at`, a
flat `status_tags` map, and `fleet_snapshot_json`. Both thread timings are fixed with no jitter:
- the heartbeat sleeps `cfg_.heartbeat_interval` (default 30 s, `agents/core/include/yuzu/agent/agent.hpp:19`)
  in its loop in `agents/core/src/agent.cpp` (about l.2550-2559);
- the snapshot pump sleeps a fixed 30 s (`agent.cpp`, `snapshot_pump_thread_`, about l.1681-1717).

**Topology body.** `fleet_snapshot_json` carries the Echo plugin's `fleet_snapshot.v1` document: every process
(user and redacted cmdline), the live connections merged with the last hour's closed `tcp_live` rows,
and the local IPs. Its embedded `ts` and per-connection `last_seen_seconds_ago` change every run. The
pump bumps its sequence on every run and never compares content. So the 50-800 KB body rides nearly
every beat. The proto comment's "5-20 KB, about once per two heartbeats" is wrong on both counts.

Its sole consumer is `FleetTopologyStore`, which feeds:
- the `/viz` fleet and host views;
- MCP `get_fleet_topology` and `get_host_topology`;
- the Hardware list's claimed-IPs column.

**Status tags.** About 97 `yuzu.*` tags are rebuilt and sent whole every beat (`agent.cpp`, from
`req.mutable_status_tags()` at about l.2583 to about l.3117):

| Family | Keys (approx.) | Producer | Server consumers |
|---|---|---|---|
| Identity | `yuzu.os`, `.arch`, `.agent_version`, `.healthy` (constant `"1"`), `.plugins_loaded`, `.plugins_failed` | agent core | `AgentHealthStore::recompute_metrics`: `yuzu_fleet_agents_by_{os,arch,version}`, `yuzu_fleet_plugin_init_failed` |
| Activity counters | `yuzu.uptime_s`, `.commands_executed` | agent core | `commands_executed` feeds the fleet rollup. `uptime_s` has no server consumer found on `origin/dev`; only gateway tests read it. |
| Dedup (HA WS-0) | `yuzu.dedup_degraded`, `_replays`, `_claim_errors`, `_record_terminal_misses`, `_record_errors`, `_release_errors` (6) | agent core | fleet gauges, `docs/command-dedup.md` |
| OTA | `yuzu.ota_signature_refused`, `yuzu.ota_signature_mode` | agent core | fleet gauge (#416/#3807) |
| Guardian | about 65 `yuzu.guardian_*` (generation, backend, arm counts, journal counters and gauges, `*_age_seconds` / `*_stale_seconds` gauges) | `GuardianEngine` emitters, groups A-D2 | `server/core/src/guardian_*_fleet_tags.hpp` gauges. **`yuzu.guardian_generation` drives per-heartbeat re-push of lagging agents** (`server/core/src/heartbeat_ingestion.cpp`, about l.104-150). |
| Spark | `yuzu.spark_running`, `_disabled`, `_mechs`, `_armed_faulted`, `_watch_faults`, `_queued_dropped`, `_consumer_errors`, plus per-mechanism keys | `SparkEngine` | `server/core/src/spark_fleet_tags.hpp` gauges. **Absence is a posture** (shutting down emits nothing). |
| DEX observer | `yuzu.dex_observer_armed`, `yuzu.dex_observed` | DEX signal observer | fleet gauges via `recompute_metrics` |
| Plugin facts | `yuzu.plugin.<p>.<k>` (bounded `heartbeat.*` KV facts) | plugins via KV | **`yuzu.plugin.echo.db_corruption_total` + `db_quarantine_last` drive the Echo corruption audit sink on every heartbeat** (`AgentHealthStore::upsert`, #1567; `server/core/src/echo_corruption_audit.hpp`). `upsert` rewrites a pre-rename agent's `yuzu.plugin.tar.` prefix to `yuzu.plugin.echo.` at ingest (`agent_registry.cpp`, an upgrade-window shim). |
| Daily-sync skips | `yuzu.sync.<source>.skip_streak`, `.last_skip` | `emit_sync_skip_tags` | fleet gauge, inventory runbook |
| Perf (interval) | `yuzu.perf_cpu_pct`, `_commit_pct`, `_disk_lat_ms` | agent core, per-interval deltas | `yuzu_fleet_perf_*`, `/dex` performance (`server/core/src/dex_perf_rules.hpp`) |
| Network quality (interval) | `yuzu.net_rtt_p50_ms`, `_retrans_pct`, `_throughput_bps`, defined as `kNetTag*` in `server/core/src/network_perf_rules.hpp` and pinned by `static_assert` in `tests/unit/server/test_network_perf_model.cpp` | agent core, interval deltas over `steady_clock` baselines | `yuzu_fleet_net_*` (absent-not-zero), `/network` read model (`docs/user-manual/network.md`) |

The server stores them with `AgentHealthStore::upsert` (`server/core/src/agent_registry.hpp`), which
**clears and replaces** the agent's map on every beat. Fleet gauges are rebuilt from that map on a
timer, pruning agents not seen in 90 s.

Most of these values do not change from beat to beat:
- identity is static;
- counters move only on events;
- Guardian and Spark health is flat in steady state.

Only the six interval tags change by nature.

### Freshness is store-defined, not an SLO

| Rule | Constant | Keyed on |
|---|---|---|
| Topology render cache | 60 s (`FleetTopologyStore` constructor default) | server time |
| Topology stale flag (stuck-pump detector) | `kPushedStaleAfter{90}` (`fleet_topology_store.hpp`) | body `server_received_at` |
| IP-claim reclaim (anti-spoof liveness) | `kIpClaimReclaimAfter{300}` (`fleet_topology_store.hpp`) | body `server_received_at` |
| Health map pruning | 90 s (`server.cpp`, the `recompute_metrics(metrics_, std::chrono::seconds{90})` call) | last heartbeat |

Both topology liveness rules are keyed on body arrival. A scheme that sends the body less often
without a server change therefore breaks both:
- every quiet host goes stale at 90 s;
- its IPs become claimable by another agent at 300 s.

### What it costs the gateway (budget: ADR-0074 D14)

The budget is ADR-0074 D14: one gateway on 8 cores and 16 GB holds **100,000 idle agents** with
mutual TLS, inside 8 GB of memory; and a CI regression check (set by D14, not yet on `dev`) of
**64 KiB per idle agent, all-in
including the kernel's per-connection memory**. (D14 replaces the 8 KiB-per-connection goal that an
earlier draft of this ADR cited.) The measurements below show why the heartbeat's payload is a large
part of the gap to that check.

**Idle-memory harness, 2026-10-26.** N = 10,000 simulated agents on the PR #5695 code (OTP 28.4.2),
150 KB body every 30 s.
- With TLS: 826 KiB/conn BEAM (a second run gave 707).
- Plaintext: 431 KiB/conn.
- Forced GC brings TLS down to 194 KiB/conn.
- A real 836-process Mac produced a 150,178 B body.

**No-snapshot sensitivity, 2026-10-26.** Same harness, macOS, N = 5,000, body 0 bytes; two runs agree
within about 2 %.
- TLS: about 411 KiB/conn BEAM. The binary term **collapses from 475 to 38 KiB**, but process heaps
  stay about **310 KiB**. Forced GC gives 173 KiB.
- Plaintext: about 311 KiB/conn, of which about 231 KiB is heap. Forced GC gives 142 KiB.
- The heaps are grown by **decoding the 97-tag heartbeat and Register**, and they persist until GC.
  Forced GC takes the connection process from 89 to 15 KiB and the stream process from 87 to 4 KiB.
- **The post-GC floor (about 140-175 KiB) is the same with or without the snapshot.**

**100 real Windows agents, 2026-10-26**, on the PR #5695 stack at `fa10fa135`. Marginal cost per
TLS connection: 213-219 KiB BEAM and 417-468 KiB OS anon. Forced GC takes per-agent process memory
from 189 to 60 KB.

**1,000 agents, 2026-10-25:** 544 MiB anon, about 557 KiB/conn naive.

ADR-0074 D14 records the same order of magnitude on merged `dev` at 5,000 agents (about 320 to 470 KB
per agent).

ADR-0074's own Context table gives 85.0 KB of OS anonymous memory per idle agent for 100 Windows
agents under OTP `ssl`. That is not a contradiction of the 417-468 KiB above, and the two are not
comparable: ADR-0074's figure comes from the `perf/gateway-idle-mem-ktls` branch with idle agents,
while the rig run above carried today's heartbeat (a 150 KB body and the full tag map every 30 s)
on PR #5695 without settling. The difference is roughly the payload terms this ADR removes. Neither
figure is the baseline: ADR-0074 wave 0's common baseline (one method, 5,000 and 10,000 agents, on
merged `dev` and the kTLS branch) replaces both.

**Collection and buffering.**
- The gateway's connection process collects only after 1 MiB of request bytes
  (`gateway/apps/yuzu_gw/src/yuzu_grpc_stream_h.erl:79`, `COLLECT_AFTER_BYTES`).
- **Live state after GC, 2026-10-26** (term-level ledger, harness, macOS, TLS, snapshot 0 B, marginal
  from N = 1,000 to 3,000, two forced GCs per process): **131.8 KiB live per agent**. About two thirds
  of it is the decoded RegisterRequest, **kept three times**, with a 69-plugin registration:
  - the `yuzu_gw_agents` registry row (`yuzu_gw_registry.erl`): 30,112 B, of which the Register is
    26,696 and its PluginInfo list 25,696;
  - the `yuzu_gw_owner_sessions` row (`yuzu_gw_agent_sup.erl`): 27,104 B, the same Register again;
  - the `yuzu_gw_agent` owner process's `agent_info` (`yuzu_gw_agent.erl`): 26,392 B, of which only
    `hostname` is ever read.

  Those copies serve only:
  - the rare registration replay (`yuzu_gw_registry:entries_for_sessions/1` and
    `yuzu_gw_upstream:replay_send/4`; `all_register_reqs/0` is still exported but has no caller);
  - an owner restart (`yuzu_gw_agent_sup:restore_args/1`);
  - the management plane's `GetAgent`, `ListAgents` and `QueryInventory`
    (`yuzu_gw_mgmt_service.erl`).

  The server calls none of the management reads; it uses only `SendCommand` (`server.cpp`, the
  gateway `SendCommand` forwarder, and `gateway_mgmt_stub_pool.hpp`). Both registration rows also keep
  the agent's **enrollment token** for the whole session.

  The 100-agent Windows rig's agents loaded 6 plugins, which is why this did not show there.
  Production agents with most plugins look like the harness.
- ADR-2002 (the "stuck heartbeat batch" observation, about l.1445) records the operational version of
  the same cost: a 24.8 MB retained heartbeat batch wedged recovery until a gateway restart.

**Reading.** The retained Register is *live* state, about 87 KB per agent, removable only by
changing what replay sends (D14). The two wire payloads are a garbage-retention problem, not live
state:
- the snapshot inflates off-heap binary references;
- re-decoding a mostly unchanged 97-tag map every 30 s inflates process heaps.

Removing the snapshot alone is necessary but not sufficient: it leaves about 310 KiB/conn of tag
garbage. This ADR removes the wire cause of both terms. It does **not** move the post-GC floor
(process count, ssl processes, ETS, allocator slack). That belongs to ADR-0074's gateway-only memory
measures and its kTLS work, which these changes make measurable.

### Precedent

**No ADR chose either vehicle.** The topology field's recorded rationale is a commit message
(`ba7e34a8d`: "Cache-miss latency 800ms → 2ms"). The flat tag map grew one family at a time.

The accepted ADRs point the other way:
- ADR-0016's Context objects to resending unchanged data every cycle ("be kind to the network at
  fleet scale").
- ADR-0021 Decision 5 says built-in schedules ("Echo snapshot pumps etc.") become visible, tunable, disableable
  Reflexes.

Commercial endpoint platforms follow the same pattern:
- liveness is the session plus a small, randomised keepalive or state check-in;
- telemetry is pulled, batched, or sent as events;
- bulk content goes on a separate channel.

Frequent check-ins are fine when they are small.

**The stampede rule.** The owner's standing transport rule is that idle connections must be
near-free, and no periodic mechanism may fire across connections on a uniform clock. The repo
already applies it elsewhere, in `CommandRequest.stagger_seconds` and daily-sync's enrollment-herd
guard. Today's fixed 30 s timers phase-align the fleet after any mass reconnect.

## Decision detail

### D1. Tag classes

Every tag key belongs to exactly one class. The classification is one table in
`common/include/yuzu/status_tag_classes.hpp`, keyed by exact key or by declared prefix. It is pure
data, so it is allowed under the #2549 firewall.

| Class | Keys | Wire rule | Server rule | Why |
|---|---|---|---|---|
| **Interval** | `yuzu.perf_cpu_pct`, `yuzu.perf_commit_pct`, `yuzu.perf_disk_lat_ms`, `yuzu.net_rtt_p50_ms`, `yuzu.net_retrans_pct`, `yuzu.net_throughput_bps` | every heartbeat, all present values | **replace** the agent's interval map on each heartbeat; a key absent this beat is absent on the server | Each value is a measurement **over this beat's interval**, from `hb_prev_*` baselines. Absent means "not measured this interval", and the gauges are absent-not-zero (`docs/user-manual/network.md`). Carrying an old rate forward under a delta would publish a stale rate as current, which is a false reading in `yuzu_fleet_net_*` and `/network`. The `kNetTag*` pins and their `static_assert` are unchanged. |
| **State** | every other `yuzu.*` key, including the dynamic `yuzu.plugin.<p>.*`, `yuzu.sync.<src>.*` and per-mechanism `yuzu.spark_*` keys | full set at Register; afterwards upserts and removals since the last acknowledged beat, plus the digest | **merge** into the agent's state map, then verify the digest (D3) | Values are static or change on events. Re-sending them every 30 s is the garbage the harness measured. |

**Unknown keys** (an agent emitting a key the table does not list) are classified **state** by
default. A unit test fails if any key the agent core can emit is not explicitly listed. The default
exists only so an unlisted plugin fact degrades to "sent on change" rather than being dropped.

**Tag caps, applied by the agent.** The same header holds the tag caps, next to the class table: at
most 512 keys, at most 64 KiB per key or value, at most 256 KiB of keys and values in total, and
every key and value valid UTF-8. The numbers are today's gateway caps (D3, step 2). The agent applies
them to the set it is about to emit, interval and state together, **before** it diffs against its
base and computes the digest:
- a key or value over 64 KiB, or not valid UTF-8, is dropped;
- the remaining keys are admitted in key order, interval keys first, until the next one would pass
  512 keys or 256 KiB in total; the rest are dropped;
- every drop is counted (`yuzu_agent_status_tags_dropped_total{reason}`, D13) and logged once per
  key per process.

A value is dropped, never truncated, because a truncated value would be published as a real one. So
the digest covers exactly the set that is sent, and a payload the server rejects for a cap (D3) is a
defect, not an oversize agent.

**Retired and changed keys** (no back-compat):
- **`yuzu.uptime_s` is retired.** It changes every beat by construction, which makes it the worst
  possible state tag, and no server code reads it.
- **`yuzu.started_at`** (agent epoch seconds at process start, a static state tag) replaces it. The
  server derives uptime at read time.
- **`yuzu.healthy`** stays as a static state tag. Its value is always `"1"`, so it costs nothing
  under deltas. Retiring it is left to its consumers.

**Age-valued Guardian gauges** (`yuzu.guardian_*_age_seconds`, `*_stale_seconds`,
`*_headroom_blocked_seconds`) stay in the state class. They are emitted only while their condition
holds, so they cost bytes only during an incident, when the information is wanted. Re-expressing them
as "since" timestamps would remove even that. That is not decided here, because it changes their
emitters' contract (`guardian_*_fleet_tags.hpp`).

### D2. Wire shape

```proto
// agent.proto
message StatusTags {
  map<string, string> interval = 1;   // complete interval set for this beat (replace)
  map<string, string> upsert   = 2;   // state keys added or changed since the base
  repeated string     removed  = 3;   // state keys deleted since the base
  string state_digest          = 4;   // "v1:" + 32 lowercase hex over the agent's FULL state set after this change
  bool   full                  = 5;   // true: `upsert` IS the complete state set; server replaces, `removed` must be empty
  string base_digest           = 6;   // state_digest of the base this delta was computed against; empty when full = true
}

message RegisterRequest {
  // fields 1-7 unchanged
  bytes status_tags_pb = 8;           // serialized StatusTags, full = true, interval empty; base for the first heartbeat
}

message HeartbeatRequest {
  string session_id = 1;
  yuzu.common.v1.Timestamp sent_at = 2;
  map<string, string> status_tags = 3 [deprecated = true];  // ADR-0073: not populated; ignored by every receiver
  bytes fleet_snapshot_json = 4 [deprecated = true];        // ADR-0073: not populated; ignored by every receiver
  TopologyDigest topology = 5;        // D5; the gateway passes it through untouched
  bytes status_tags_pb = 6;           // serialized StatusTags; OPAQUE to the gateway (D4)
}
// HeartbeatResponse and BatchHeartbeatResponse are unchanged.
```

**Why the tags are `bytes`, not a typed sub-message.** The gateway decodes `HeartbeatRequest` to
admit it (it needs `session_id`) and re-encodes it into a batch. A typed `StatusTags` would be
decoded into Erlang terms on every beat, which is the heap growth the harness measured. It would
also tie gateway gpb regeneration to every tag-schema change. As `bytes`, the payload is one binary.
It is not a sub-binary of the frame: the gateway's gpb options (`gateway/rebar.config`) leave
`copy_bytes` at its default, so the decoder copies it, one flat copy and no term per tag. The
gateway cannot interpret it, so opacity is enforced by the
type, not by review discipline.

The cost is one extra decode on the server and agent, which is negligible. Producers (agent) and
consumers (server) use the generated `StatusTags` type.

`buf breaking` runs with `WIRE_JSON` plus the explicit no-delete rules in `proto/buf.yaml` (the
`proto-compat` job in `.github/workflows/ci.yml`). It accepts this shape with no exemption, because
nothing is subtracted: fields 3 and 4 stay, deprecated, and everything else is an addition.
`buf` covers `proto/` only. The gateway's two copies of each file (the flat
`gateway/priv/proto/<x>.proto`, which `<x>_pb` is generated from, and the nested
`gateway/priv/proto/yuzu/<pkg>/v1/<x>.proto`, which other protos import) are edited by hand in the
same change. `gateway/scripts/check-proto-codegen.sh` checks the two copies against each other and
against the committed `_pb.erl` modules, but nothing checks them against `proto/` or applies the
no-delete rule to them, so review does.

**Deletions are explicit.** A state key the agent no longer emits goes in `removed` once, and the
server erases it. This preserves every "absence is meaningful" posture:
- Spark's ABSENT posture on shutdown;
- a cleared `yuzu.plugins_failed`;
- a sync source with no skips.

A key cannot appear in both `upsert` and `removed`; the server rejects such a payload (D3, step 3).

**Base and acknowledgement.**
- The agent's base is the state set as of its last **acknowledged** heartbeat, or the Register's
  full set right after (re)registration. The heartbeat thread owns it (D8).
- "Acknowledged" means the RPC returned OK. That comes from the gateway (which answers locally) or
  from the server.
- A failed or timed-out heartbeat does not advance the base, so its changes repeat in the next
  delta.
- Every delta names its base in `base_digest`. The server applies a delta only to the base it names
  (D3, step 6), so a delta computed against a base the server never reached, or a reordered older
  delta, cannot be applied to the wrong map and pass by coincidence.
- A heartbeat the gateway acknowledged but later lost (keep-newest coalescing, buffer drop, oversize
  drop) is caught by the digest (D3), not by the agent.

### D3. Divergence detection

The **state digest** is SHA-256 over the full state set, truncated to the first 16 bytes and
rendered as `"v1:"` plus 32 lowercase hex characters. Each `(key, value)` pair is encoded as two
u32-little-endian length-prefixed byte strings, and pairs are sorted by key bytes. Interval tags are
excluded, since they are complete on every beat. An empty set has a defined digest.

**One implementation.** The digest function lives in `common/include/yuzu/status_tag_digest.hpp`,
used by the agent and by the server alike. It is pure computation with no I/O, store or wire types,
which the #2549 firewall permits. OpenSSL is already a dependency of both binaries. Unlike ADR-0016's
blob hash, the canonical form therefore exists once, and the two sides cannot drift.

**Versioning.** The server verifies only the digest prefixes it implements; this ADR defines `v1:`.
Any other prefix is counted `unverifiable` and never triggers a repeating resync (step 5). Golden
test vectors for `v1` (the empty set, one pair, key ordering, a multi-byte UTF-8 value) live in one
checked-in file that both the agent and the server test suites read, so a change to the canonical
form fails both.

**On each heartbeat** the server (`HeartbeatIngestion`, `server/core/src/heartbeat_ingestion.{hpp,cpp}`,
shared by direct `Heartbeat` and gateway `BatchHeartbeat`):

1. **Absent payload.** An empty `status_tags_pb` comes from an agent older than this ADR: an
   upgraded agent always sends a `state_digest`, so its payload is never empty. The server applies
   nothing from it, requests no resync and counts `absent`, and it withholds any state map the
   entry still holds, as for an agent rejected three times (below): an older binary that
   connects under an `agent_id` whose entry holds a newer process's verified map (a rollback or a
   reinstalled older package within the 90 s prune) must not have that map served as current,
   and its absent heartbeats keep refreshing the entry, so the prune would never remove it. `absent` heartbeats are excluded from the
   divergence alert (D13). They are what an un-upgraded agent produces during the upgrade window
   (*Upgrade consequence* above).
2. **Decode and caps.** Decodes `status_tags_pb` and checks it against the tag caps: at most 512 keys, 64 KiB per key or
   value, 256 KiB in total, valid UTF-8. These caps are enforced at the gateway today
   (`yuzu_gw_heartbeat_buffer.erl`: `MAX_STATUS_TAGS`, `MAX_TAG_ITEM_BYTES`, `MAX_TAG_BYTES_TOTAL`
   at l.117-130, and `screen/1` with the UTF-8 repair at about l.483-583). A payload that fails them
   is discarded and counted `rejected`, once: it is never also counted `diverged`. The agent is
   handled like a `diverged` one for the resync, subject to the backoff below. The agent applies
   the same caps before it digests (D1), so a rejection means an agent or encoding defect. Two
   differences from today, stated so they are not mistaken for parity:
   - the caps are checked **after** the server decodes the bytes, so the decode itself is bounded
     only by the size of the RPC message that carried it, not by the tag caps;
   - invalid UTF-8 is **rejected, not repaired**. The tag maps are proto3 `string` fields, whose
     C++ parse fails on invalid UTF-8, so the whole payload is rejected where the gateway today
     repairs the offending bytes and keeps the rest.

   A per-agent resync backoff (D8) stops a persistently rejected agent from re-requesting a full
   set every minute.
3. **Class check.** A key in `interval` that the class table (D1) does not classify interval, a key
   in `upsert` or `removed` that it classifies interval, a key in both `upsert` and `removed`, or
   a `full` payload with a non-empty `removed` or `base_digest` (D2), makes the payload
   `rejected`, as in step 2. Nothing from it is applied.
4. **Interval.** Replaces the agent's interval map with `interval`. A heartbeat that ended at step
   1, 2 or 3 clears the interval map instead: nothing measured this interval reached the server, and
   a kept value would be a stale rate published as current.
5. **Digest version.** If `state_digest` carries a prefix the server does not implement, the server
   counts `unverifiable`, leaves the state map unchanged and requests no resync, because a resync
   would bring back the same prefix (see *Versioning* above). The stored map is withheld, as for
   an agent rejected three times (below), until a verifiable payload is accepted, so the last
   `v1`-verified map is never served as current behind an unverifiable payload.
6. **State.** Then branches:
   - If `full`: compute the digest of `upsert`. If it equals `state_digest`, replace the state map
     with `upsert`, store the digest, and count `full`; the agent is **synced**. If not, the payload
     is `rejected`: a full set that does not match its own digest is a defect.
   - Else if the server holds no state map for the agent (server restart, HA replica change, an
     entry pruned after 90 s without a heartbeat, a Register that never reached this replica): apply
     nothing, **request `__resync__.tags`** (D8), and count `no_base`.
   - Else if `base_digest` differs from the stored digest: if `state_digest` already equals the
     stored digest, the delta is a duplicate or its changes are already applied, and the agent is
     **synced** with nothing applied. Otherwise keep the map, **request `__resync__.tags`** (D8), and
     count `diverged`.
   - Else if the delta is empty (no `upsert`, no `removed`): the agent is **synced** if
     `state_digest` equals the stored digest, with no copy and no hash; otherwise `diverged`, as
     above. This is the steady-state case, so a quiet agent costs one string compare per heartbeat.
   - Else: apply `removed`, then `upsert`, to a copy. Recompute the digest. If it equals
     `state_digest`, commit it with its digest and the agent is **synced**. Otherwise keep the
     pre-delta map (the last verified state), **request `__resync__.tags`** (D8), and count
     `diverged`.

A diverged or unbased agent keeps its last verified state, if any, until the full set arrives. Its
interval tags are always current. The full set arrives on the agent's next heartbeat after
`__resync__.tags` reaches it (D8): at most 36 s after delivery (a jittered 30 s beat, D9). Delivery
itself can wait for the per-replica rate limit and the per-agent interval (D8).

**An agent rejected three times in a row is withheld.** Its last verified state map is kept but not
served: its state-derived gauges are absent and the per-heartbeat hooks see no state, as for
`no_base`, until a payload is accepted. A defect
that keeps an agent rejected must not show its last verified Guardian, dedup or Spark state as
current indefinitely.

**Per-heartbeat side effects read the merged view, never the wire:**
- Guardian generation reconcile (`yuzu.guardian_generation`);
- the Echo corruption audit sink (`yuzu.plugin.echo.db_corruption_total` and `db_quarantine_last`).

`upsert`'s ingest-time rewrite of the legacy `yuzu.plugin.tar.` prefix is not carried into `apply`.
It has no work left: an agent from before the rename is older than this release, so its heartbeat
is `absent` (step 1) and carries no tags. Rewriting a key after the agent digested it would also
make every such delta fail the digest check.

Both depend on firing on **every** heartbeat, not only on change. The reconcile re-pushes a still
lagging agent; the corruption sink retries a candidate the gate skipped. So they run after step 6,
over the agent's current merged state.

**At registration.** Direct `Register` and `ProxyRegister` pass `RegisterRequest.status_tags_pb` to
the same function, as a `full` payload, on the replica that handles the registration. The caps, the
class check and the digest check all apply. Every Register, whatever its tag outcome, first drops
the agent's existing state map and digest on this replica, so a state map never outlives the
process that sent it. The drop clears the map and digest under `mu_` but keeps the agent's entry
and bumps its per-agent version counter, which is monotonic for the life of the entry and never
reset by a drop, so any `apply` that read before the drop fails its commit check (below) and is
counted `diverged`; a drop never re-arms a stale apply. An empty field is then `absent` (until
ADR-0074 wave 2: from then a Register's `status_tags_pb`, empty or not, is counted
`unverified_session`, never `absent`, D16). A rejected Register payload installs no
state map, so the agent's first heartbeat is `no_base` and requests a resync.
Registration itself never fails because of the tags. From ADR-0074 wave 2 the Register payload is
ignored as state and the base comes from the first signed full set after the session's challenge
verifies (D16).

**Locking.** `AgentHealthStore::apply` holds the store's `mu_` only to read, copy and commit:
- under `mu_`, it reads the agent's stored digest and per-agent version counter. An empty delta
  ends here (the digest compare above): no map is copied. Only a non-empty delta copies the
  agent's state map; a `full = true` set replaces the map and never copies the old one;
- it decodes, applies the delta to the copy and hashes **outside** `mu_`, so no SHA-256 runs under
  the fleet-wide mutex;
- under `mu_` again, it commits only if the agent's version is unchanged, and bumps it. A changed
  version means two heartbeats for one agent raced. The later one is counted `diverged`, and the
  next delta or a resync settles it;
- the per-heartbeat hooks receive copies of the values they read and run outside `mu_`, as the
  corruption sink does today, so the 90 s prune cannot erase anything they hold;
- `apply` only returns an outcome. The caller makes any resync request after `apply` returns, never
  under `mu_` (D8).

Deprecating `HeartbeatRequest.status_tags` makes any surviving direct read a deprecation warning,
not a compile error. The enforcement for this invariant is a lexical test that no non-generated
source reads or writes heartbeat fields 3 or 4.

### D4. The gateway is an opaque relay

**Owner ruling, 2026-10-26, reworded 2026-10-28: no per-agent state beyond the connection.** The
gateway relays what this ADR introduces without interpreting it. Fleet-level state that any gateway
could rebuild, such as ADR-0074's cached CRL, drain flag, gateway list and cluster membership, is
outside this rule; this ADR adds none of it.

- **No parsing.**
  - `status_tags_pb` is `bytes` (D2), never decoded.
  - `TopologyDigest` is passed through as a field of the heartbeat it already decodes, never read.
  - `ReportTopology` is decoded and re-encoded by the gateway without being interpreted (D7: the
    `report_inventory/2` pattern receives a decoded map), so its `digest` is `bytes` too.
- **No new per-agent state.** Resync is a server-to-agent command on the existing command path
  (D8). The gateway holds no resync bits and no per-agent tag or digest state. There are no new
  `BatchHeartbeatResponse` fields.
- **Coalescing is keep-newest, over whole heartbeats.**
  - **Today:** the buffer keeps one entry per session, and a newer heartbeat replaces the older
    one's fields except the snapshot, which keeps the newest non-empty one
    (`yuzu_gw_heartbeat_buffer.erl`, header l.13-24 and `coalesce/2` at about l.588).
  - **Under this ADR:** a newer heartbeat **replaces the older one whole**. That is simpler than
    today and needs no understanding of deltas.
  - **Rejected alternative: forward-all** (keep every heartbeat per session). It would make buffer
    memory grow per session with outage length, which is exactly ADR-2002's stuck-batch failure.
  - **The cost of keep-newest:**
    - any state change carried only in a dropped older heartbeat is missing at the server;
    - the next delta then fails the digest check (D3), and the server re-requests the full set with
      `__resync__.tags`. The agent answers with full heartbeats until two are acknowledged (D8), so
      one more coalescing during the resync does not lose the full set.
    - Coalescing happens only when a session sends two beats before a flush. In steady state that is
      rare at the default flush interval (`heartbeat_batch_interval_ms`, 1000 ms, valid 100 to
      60,000), far below the 24 s minimum jittered heartbeat. The gateway does not enforce that
      relation: a flush interval configured near 24 s or above makes coalescing routine, and each
      coalesced state change then costs a resync. `docs/user-manual/gateway.md` states the relation.
    - It is routine during an **upstream outage**. `AgentHealthStore` entries are not removed when a
      stream or upstream connection ends (`AgentHealthStore::remove` has no production caller); they
      are pruned after 90 s without a heartbeat. So an outage shorter than 90 s leaves the server's
      bases in place, and only the agents whose state tags changed during it diverge once. After a
      longer outage every entry is gone, every agent's next heartbeat is `no_base`, and all of them
      resync once. Either way the server issues at the configured rate: N / 2000 s per replica, where
      N is the agents whose heartbeats reach it, so about 50 s of issuing for N = 100,000 if the
      issuer reaches that rate (D8: at measured Postgres latencies it may take 100-400 s).
  - The digest makes keep-newest correct, not merely tolerable. Whatever a lost heartbeat carried,
    the next delta's `base_digest` no longer matches the server's stored digest, and the server
    re-requests the full set (D3, step 6). A later heartbeat whose `state_digest` already equals the
    server's view needs no resync.
- **Every other lossy path is unchanged in behaviour and becomes self-healing.** All of these lose a
  delta, and the server then diverges and resyncs:
  - the buffer-full drop;
  - the oversize drop, now judged on the **whole encoded heartbeat's** byte size only, through
    `estimate_bytes/1` counting the new fields (slice 3);
  - the non-transient rejection.
- **What the gateway stops doing.** It no longer decodes, counts, size-checks or UTF-8-repairs
  individual tags (`yuzu_gw_heartbeat_buffer.erl`, about l.483-583); that moves to the server (D3,
  step 2). The tag-strip path is removed. The `heartbeat_invalid` drop reason **stays**, for the
  drops that remain: a heartbeat whose session id cannot be keyed (admission already rejects such a
  session), and one the encoder raises on when a chunk is sent (`yuzu_gw_heartbeat_buffer.erl`,
  `screen/1` at about l.483-493 and the flush's encoder-raise split at about l.781-797). Both
  `status_tags_pb` and `TopologyDigest.digest` are `bytes`, so no field this ADR adds can make the
  encoder raise; a typed `string` digest would have, silently dropping every heartbeat of a session
  that sent a bad one. The gateway does **less** per
  heartbeat than today.

**Pre-existing gateway state.**
- **Removed by this ADR:** the retained RegisterRequest, in all three session copies, and the
  transient fourth copy in the pending Register-to-Subscribe row (D14).
- **Kept, because it is the connection:**
  - the per-session `yuzu_gw_agent` process and its routing record (ids, connection, stream home,
    owner key, `connected_at`, observed peer);
  - the session-index ETS rows;
  - local heartbeat answering (`yuzu_gw_agent_service:heartbeat/2`, about l.448-466).
- **Removed with the Register:** the plugin-name list (D14).
- **Kept, and outside this ADR's scope:** two kinds of per-agent state beyond the connection that
  today's gateway already holds, which ADR-0074 Conflict 5 leaves to its wave 4 (to keep as
  rebuildable state, or to change):
  - the per-agent `pg` groups across cluster members (`pg:join` in `yuzu_gw_registry.erl`);
  - the DISCONNECTED resend window after a connection ends (the held-notification resend in
    `yuzu_gw_upstream.erl`).

  This ADR neither adds to them nor removes them. D4's "no per-agent state beyond the connection"
  is a claim about what this ADR introduces, not a claim that the gateway meets the rule today.

A fresh Register is decoded **transiently** to forward it as `ProxyRegister`, and nothing from it
is kept, so its `status_tags_pb` (field 8) never enters gateway state. Its enrollment token is in
gateway memory only for that decode and forward.

### D5. Topology digest and pump

**`TopologyDigest`** (heartbeat field 5):

```proto
message TopologyDigest {
  bytes digest = 1;                           // ASCII "v1:" + 32 lowercase hex; empty until the first good run
  yuzu.common.v1.Timestamp last_pump_at = 2;  // agent clock, last COMPLETED run, any outcome; compared for CHANGE only
  TopologyPumpOutcome last_outcome = 3;       // OK | TRUNCATED | FAILED | DISABLED
  uint32 pump_interval_s = 4;                 // configured base pump interval (--topology-interval); 0 when DISABLED
}
```

- `last_pump_at` advances at the end of every run the pump completes, whatever its outcome (`OK`,
  `TRUNCATED` or `FAILED`). It is the pump's progress marker, so the server can tell a pump that
  stopped running from one that runs and fails. It never advances under `DISABLED`, because no run
  happens.
- `pump_interval_s` is the base interval before jitter. The server needs it because
  `--topology-interval` is tunable from 30 to 900 s (D9), so no fixed staleness threshold fits
  every agent (D6).
- `last_outcome` is the wire view of the last run. `yuzu_agent_topology_pump_total{outcome}` (D13)
  splits `OK` into `ok` (the digest changed) and `unchanged` (the digest equals the previous
  run's); the wire carries `OK` for both. `DISABLED` has no metric label, because no run happens.

The owner's ruling described "one tiny digest tag". It is a typed field instead, for three reasons:
- a per-run-changing tag would turn into a state-tag delta on every pump;
- tags count against the tag caps;
- a typed field is visible in the contract.

**The topology digest is computed by the Echo plugin** (formerly TAR), inside its `fleet_snapshot`
builder (`agents/plugins/echo/src/echo_fleet_snapshot.{hpp,cpp}`, action `echo.fleet_snapshot`), and emitted as a top-level `content_digest` member. That is a
`schema_minor` bump from 2 to 3; the schema name `fleet_snapshot.v1` is unchanged, and the digest
input includes the new `schema_minor`. Definition `v1`: SHA-256, first 16 bytes, `"v1:"` plus 32 hex
characters, over a u32/i64 little-endian, length-prefixed encoding of:

1. `schema`, `schema_minor`, `hostname`.
2. `local_ips`, sorted and de-duplicated.
3. `processes[]` as tuples `(pid, ppid, name, cmdline, user)`, sorted, duplicates kept.
4. `connections[]` as tuples `(proto, local_addr, local_port, remote_addr, remote_port, remote_host,
   state, pid, process_name)`, sorted, duplicates kept.
5. The truncation flags and the source-paused flags.

**Excluded as volatile:** `ts`, and every row's `last_seen_seconds_ago`.

The builder holds one static list classifying every key it can emit, at the top level and in each
row, as digested, volatile, or `content_digest` itself (the output, never an input). The list covers
the keys emitted only on some runs: `process_source_paused`, `tcp_source_paused`, and a
connection row's `last_seen_seconds_ago`, which a live row omits. A test builds documents that
exercise every such key (both sources paused, both truncation flags set, live and closed rows)
and fails if any built document contains an unclassified key. **The server treats this digest as opaque.**
It stores the value that arrived with the body, rejects a report whose `digest` disagrees with the
body's `content_digest`, and never recomputes it. That keeps one implementation (Echo) and keeps JSON
canonicalisation out of the server.

**Pump.** The pump stays a Run()-lifetime thread (`snapshot_pump_thread_` in `agent.cpp`). Each run:
1. execute `echo.fleet_snapshot` via `LocalDispatcher`;
2. publish the body, digest, `last_pump_at`, outcome and `pump_interval_s` as **one record**;
3. sleep a jittered `--topology-interval` (default 60 s; D9).

Truncated runs (over 2 MiB) keep the previous body and digest and record `TRUNCATED`; a failed run
keeps them too and records `FAILED`.

**One record, published and read whole.** The pump builds an immutable record and replaces the
shared pointer to it under `snapshot_mu_` in one step. The heartbeat thread (for `TopologyDigest`)
and the topology sender (for `ReportTopology`) each copy that pointer once under the same mutex
and read every field from the copy. Neither reads the body and the digest in two steps, so a report
can never pair one run's body with another run's digest, which the server would reject as
`DIGEST_MISMATCH`. Today's pump publishes the body under `snapshot_mu_` and a sequence number as a
separate atomic (`latest_snapshot_`, `latest_snapshot_seq_`); both go.

### D6. Server topology liveness from the digest

Each topology slot gains these fields:
- `digest`;
- `body_received_at`, held twice: on `steady_clock` for every duration, and on the wall clock for
  display only;
- `last_heartbeat_at`: the last heartbeat that carried a `TopologyDigest` field for the agent,
  whatever its digest. It is the liveness key for `agent_silent`;
- `confirmed_at`: the last heartbeat whose digest equalled the slot's. It is the key for the IP-claim
  refresh only;
- `pump_marker` and `pump_advanced_at`: when `last_pump_at` last **changed**. The comparison is
  inequality, never ordering, so an agent clock step cannot keep a slot fresh or age it. It is
  updated on every heartbeat for an agent that has a slot, whether or not the digest matches, since
  a pump that runs and finds new content is not stuck;
- `last_outcome`, `outcome_since` (when `last_outcome` last changed value) and `pump_interval_s`,
  from the latest heartbeat;
- `mismatch_since`.

**Every D6 duration is measured on the server's `steady_clock`.** That covers `last_heartbeat_at`,
`confirmed_at`, `pump_advanced_at`, `outcome_since`, `mismatch_since`, the no-slot first sighting,
the 300 s IP-claim reclaim, the 300 s retain-on-disconnect, `kReportGrace` and the connection-age
rebase. The wall clock only renders ages and `body_received_at` for display, and stamps audit rows.
A wall-clock step therefore cannot show a dead agent as live, expire every slot at once, or free a
live agent's IP claims. This changes today's store: `push_snapshot` and the stale check key on
`server_received_at` from `system_clock` (`fleet_topology_store.cpp`), and the 90 s stale and 300 s
reclaim rules move to `steady_clock` with it. Only the render cache's age already uses
`steady_clock`. The store's tests inject the clock, so a test advances it rather than pre-setting a
receipt time.

Every row below sets `last_heartbeat_at` and the pump fields when the agent has a slot.

| Heartbeat says | Server does |
|---|---|
| digest equals slot | `confirmed_at = now`; refresh the slot's IP claims; clear `mismatch_since` |
| non-empty digest, differs from slot | set `mismatch_since` if unset. The agent's change report is expected; past `kReportGrace` (120 s), issue `__resync__.topology` (D8) |
| non-empty digest, no slot | record the first sighting in the agent's no-slot entry (below). The agent's STARTUP or CHANGED report is expected; past `kReportGrace` from the first sighting, issue `__resync__.topology` (D8). No request while the agent's last report was rejected and the digest has not changed since (below) |
| empty digest (no good run since the agent started) | no request: there is no body to ask for. The slot, if any, is not confirmed, so its claims are not refreshed |
| no field, or `DISABLED` | no request. Drop any slot and release its IP claims: there is no evict rule for a connected agent's slot, so it is not left to age |

**An accepted report** (any reason) installs or replaces the slot. It sets `digest` and
`body_received_at`, sets `confirmed_at = now`, clears `mismatch_since`, and claims the body's
`local_ips` through first-claim-wins, which also refreshes them. It drops the agent's no-slot entry.
`last_heartbeat_at` and the pump fields stay heartbeat-driven. The owner-live test inside
`push_snapshot` (today `now - server_received_at > kIpClaimReclaimAfter` on the owner's slot) reads
the owner's `confirmed_at`, so a quiet owner confirmed by heartbeats keeps its IPs, and a
retained `disconnected` slot holds no claims to defend.

**The slot cap.** `kPushedMapHardCap` (100,000) still bounds the map. When it is reached and a new
agent's slot is installed, the victim is chosen in this order: a retained `disconnected` slot
first, oldest disconnect first; otherwise the slot with the oldest `confirmed_at`. Today the victim
is the oldest `server_received_at` (`fleet_topology_store.cpp`), which under this ADR would be the
quietest healthy host, whose body is the oldest because nothing changed. Each eviction still writes
`topology.push.evicted_for_cap`.

**No-slot entries.** For a connected agent with no slot, the store keeps a small entry: the first
sighting of a non-empty digest, `last_heartbeat_at`, and the digest and reason of the agent's last
rejected report. An entry is dropped when a slot is installed or the agent's stream closes, so the
entries are bounded by the agents whose heartbeats reach this replica, under the same cap as the
slots (`kPushedMapHardCap`).

**A heartbeat refused under D16 (from ADR-0074 wave 2).** A heartbeat that reaches the session but
whose state is refused (`unverified_session`, `replayed`, `bad_signature`, `unsigned`) refreshes the
liveness key `last_heartbeat_at` only, because the agent is alive. It never falls into the "no field
or `DISABLED`" row, so it drops no slot and releases no IP claim, and it moves neither `confirmed_at`
nor the pump fields. An agent in its challenge window therefore shows `awaiting_report` or
`not_reported`, never `agent_silent`; a slice-11 test holds a session `challenge_pending` past 90 s
and asserts its slot and claims survive and its `stale_reason` is not `agent_silent`.

**The grace for an agent with no slot.** An agent's own report normally arrives first: its STARTUP
report goes within 60 s of its first body (D7), and the heartbeat that first shows the digest can
arrive before it. Waiting `kReportGrace` from the first sighting means a normal start sends the body
once, not once as STARTUP and again as RESYNC.

**After a rejected report.** A report the server rejects (`PARSE`, `DIGEST_MISMATCH`, `OVERSIZE`,
`IP_CONFLICT`) installs no slot and leaves an existing slot as it was. The rejected report's digest
and reason are recorded on the no-slot entry or, for an agent that holds a slot, on the slot, and
the rule below applies to both. While the heartbeat digest still equals the rejected report's
digest, the server issues no `__resync__.topology` for that agent: a resync would bring back the same
body and the same rejection, every 5 minutes, defeating the agent's own back-off. The agent's retry
rule covers it instead (D7: a full floor after `IP_CONFLICT`, exponential back-off otherwise). A new
digest clears the record. `UNKNOWN_SESSION` is refused before the session is resolved, so it
records nothing. From ADR-0074 wave 2 (D16) three more reasons exist, and none of them records the
rejected digest or suppresses the topology resync: on `UNVERIFIED_SESSION` the agent retries when
it receives the `__resync__` the server marks after the session's challenge verifies (D14, D16;
the agent has no other verification signal), with no back-off step; on `REPLAYED` it re-signs with a
fresh sequence and retries once; on `BAD_SIGNATURE` it backs off exponentially, as for any other
rejection. A slice-11 test covers each.

**`stale_reason` is a closed enum.** Every rendered machine carries `stale` and `stale_reason`.
`stale` is true exactly when `stale_reason` is not null; a fresh machine has `stale_reason = null`.
When several conditions hold, the first in this order wins:

| Order | `stale_reason` | Condition | Notes |
|---|---|---|---|
| 1 | `offline` | a host added from the durable offline-host roster (`merge_offline_topology`): no slot and no live session on this replica | today's offline placeholder: `ts = 0`, empty rows. It outlives every slot rule, so a host offline for more than 300 s is never confused with a connected one. |
| 2 | `disconnected` | slot retained after its stream closed | below |
| 3 | `agent_silent` | connected slot, `now - last_heartbeat_at > 90 s` | Same 90 s as `kPushedStaleAfter`: two jittered heartbeats (at most 36 s each) plus gateway flush slack. Keyed on any heartbeat, so a live agent whose report is late reads `body_pending`, never `agent_silent`. |
| 4 | `pump_stuck` | `now - pump_advanced_at > T`, or `last_outcome ∈ {TRUNCATED, FAILED}` and `now - outcome_since > T`, where `T = 3 × 1.2 × pump_interval_s + 90 s` | Three missed runs at the longest jittered sleep, plus the 90 s heartbeat window, because the server sees a run only on the next heartbeat after it. `pump_interval_s` is clamped to the 30-900 s flag range before use, and a value of 0 (`DISABLED`) never evaluates this row. At the 60 s default `T` is 306 s; at 900 s it is 3,330 s. The server never assumes the default. |
| 5 | `report_rejected` | connected, last report rejected, digest unchanged since: no slot, or a slot whose body differs from the rejected digest (so a slotted agent with a pending rejected digest reads this, not `body_pending`) | new; the reason is in the metric and, for `IP_CONFLICT`, the audit row (D7) |
| 6 | `body_pending` | `mismatch_since` older than `kReportGrace` | new |
| 7 | `awaiting_report` | connected, no slot, a non-empty digest seen: within `kReportGrace` of the first sighting, or a resync sent or `deferred` | new. After a server restart a host reads `offline` (row 1), or is absent if it is not in the durable roster, until its reattach lands; then it reads this until its body lands, which can take about 8 min per 100,000 agents (D8). |
| 8 | `not_reported` | connected, no slot, and no non-empty digest: no field, an empty digest, `DISABLED`, or no heartbeat on this replica yet | today's roster placeholder |

- **IP-claim reclaim** stays at 300 s, keyed on `confirmed_at`. A quiet host keeps its claim with a
  ~50-byte field; a silent host loses it at 300 s, as today.
- **Retain on disconnect** replaces evict-on-disconnect (`FleetTopologyStore::evict_pushed`). This
  **amends** fleet-viz invariant UP-5 ("Eviction on disconnect", `docs/fleet-viz-invariants.md`):
  its claim-release half stands, and its slot-drop half is replaced (open point 2). On stream close,
  IP claims are released **immediately**, but the body and digest are kept for 300 s, rendered
  `disconnected`. On the first confirming heartbeat after a reconnect, the stored `local_ips` are
  re-claimed. The re-claim and `push_snapshot` call **one claim function** (the IP scan, the
  owner-live test and the install), so the two can never judge a conflict differently:
  - if they are free, the slot is live again with no body sent;
  - if any IP is held by another live agent, the claim function decides the conflict, drops the
    slot, releases its claims and marks a topology resync, all under `pushed_mu_`, and returns the
    conflict detail. The caller writes `topology.push.rejected` (detail `reason=reclaim_conflict`
    with the claimant, the IP and the owner, each sanitised as today) after the lock is released,
    as `push_snapshot` audits today, so no Postgres write is held under the fleet-wide mutex. The
    fresh body then goes through first-claim-wins. The caller does not write the row on the
    heartbeat path either: it queues it for the resync issuer's thread (D8), which writes it
    before its next pass, so several conflicts in one `BatchHeartbeat` under a degraded pool
    cannot push the batch past the gateway's 5 s call timeout. Each steady-state drain pass is bounded: it writes at most 1 s of rows
    (whatever has started by then finishes), checks the stop flag between writes and hands off to
    the stop-time drain below when it is set, and leaves the rest queued for the next pass, so a
    large backlog against a slow but healthy pool never holds up resync issuing for more than
    about a second per pass and a stop mid-drain stays inside the issuer's shutdown bound. The
    queue's depth is a gauge (`yuzu_viz_topology_reclaim_audit_queued`, D13). The queued row's
    lifecycle:
    - the queue is owned by the issuer and guarded by its own mutex, never `pushed_mu_`: the
      caller pushes the row after `pushed_mu_` is released, and the issuer swaps the whole queue
      out under the queue's mutex and writes the rows after releasing it, so no `log()` call runs
      while either mutex is held;
    - a failed write keeps the row, and every row after it, queued for the next pass: the pass
      stops at the first failed write rather than trying the rest against a degraded store, puts
      the unwritten rows back at the head of the queue, and counts each
      (`yuzu_viz_topology_reclaim_audit_total{result="deferred"}`, D13);
    - the queue is capped at `kPushedMapHardCap` rows (a retained slot conflicts at most once per
      reconnect, but a flapping agent through a degraded pool can conflict on each reconnect); an
      overflow drops the oldest row, counts it (`result="dropped"`) and logs it at WARN;
    - once the issuer's stop flag is set (at the start of `stop()`, D8), the heartbeat path stops
      queueing: ingestion is still live until the gRPC services stop, so a re-claim conflict after
      the flag would otherwise queue a row nobody writes. It logs the row's facts at WARN in the
      stop-time drain's shape and counts it `result="dropped"`; the conflict stays on
      `yuzu_viz_topology_reclaim_total{outcome="conflict"}`. This is a logged loss case, listed
      with the others below, and slice 8 delivers it with a stop test covering a conflict after
      the flag (it does not depend on ADR-0074);
    - on stop the issuer drains the queue before it exits; it starts no drain write after 5 s,
      and each drain write runs under `SET LOCAL statement_timeout` of 1 s, so a lease-held write
      cannot run on to the pool's 10 s `lock_timeout` or 30 s `statement_timeout` and the drain
      ends within about 20 s (no write starts after 5 s, and the last one can still wait out its
      4 s write lease, a 10 s connect, and run its 1 s statement), so a stop does not lose a row
      while the audit
      store is healthy and the queue is short; a row it cannot write, or has not reached when the
      deadline passes, is logged at WARN with the total and the first and last conflict. Its
      `dropped` count is best-effort, because the process is exiting and is normally not scraped
      again: the WARN log is the durable record of a stop-time loss, and
      `YuzuVizTopologyReclaimAuditDropped` sees runtime overflow drops only;
    - an unclean exit (OOM, `SIGKILL`, a crash) loses every row still queued, at most
      `kPushedMapHardCap`, and nothing counts them: the queue is in memory. A clean `stop()`
      never does, except for a conflict after the issuer's stop flag, which is logged and counted
      `dropped` (above). This is the cost of keeping the write off the heartbeat path; the conflict
      itself is still counted on `yuzu_viz_topology_reclaim_total{outcome="conflict"}`, which
      survives in Prometheus, so a gap between conflicts and written rows is visible.

    The anti-spoof evidence chain therefore records a refused re-claim as it records a refused
    push, except for the queued-row loss cases above.

  A gateway restart thus costs zero bodies for agents back within five minutes. Eviction is lazy (in
  `confirm` and `build_snapshot`), so no background loop is added.
- **Only the current session's close marks the slot.** Both disconnect paths call
  `mark_disconnected` only when `registry_.remove_agent_if_session` returned true
  (`removed_current_session`). The gateway path already gates `evict_pushed` that way
  (`gateway_service_impl.cpp`); the direct Subscribe path calls it ungated today
  (`agent_service_impl.cpp`, after `mirror_departure_to_presence`), and gains the gate. Ungated, a
  superseded session's late close would release a live session's IP claims and mark its slot
  `disconnected`. Today the next heartbeat's body repairs that; under D6 no body is due, so the
  damage would last until the next report.
- **Connection ages.** Only **closed** rows are rebased: the rows that carry
  `last_seen_seconds_ago`, which the builder sets only on rows from Echo's connection history. At
  render time they show `last_seen_seconds_ago + (now - body_received_at)`, measured on
  `steady_clock`, and a closed row older than 3600 s is dropped. A **live** row carries no
  `last_seen_seconds_ago` and keeps age 0. Age 0 means "live when the body was built, and the
  digest has not changed since". It does not mean the connection was observed at render time: the
  body may be up to one refresh floor (12-18 min) old, and its build time is the machine's `ts`.

### D7. `ReportTopology` and its gateway proxy

```proto
// AgentService
rpc ReportTopology(TopologyReport) returns (TopologyAck);
message TopologyReport {
  string session_id = 1;
  yuzu.common.v1.Timestamp sent_at = 2;
  bytes digest = 3;                 // ASCII "v1:" + 32 lowercase hex; must equal the body's content_digest
  bytes fleet_snapshot_json = 4;    // fleet_snapshot.v1, <= 2 MiB
  TopologyReportReason reason = 5;  // CHANGED | REFRESH | STARTUP | RESYNC
}
message TopologyAck {
  bool accepted = 1;
  TopologyRejectReason reject_reason = 2; // PARSE | DIGEST_MISMATCH | IP_CONFLICT | OVERSIZE | UNKNOWN_SESSION | BAD_SIGNATURE | REPLAYED | UNVERIFIED_SESSION (wave 2, D16)
}
// GatewayUpstream
rpc ProxyTopology(yuzu.agent.v1.TopologyReport) returns (yuzu.agent.v1.TopologyAck);
```

**Server.**
- Each new handler, `AgentServiceImpl::ReportTopology` and `GatewayUpstreamServiceImpl::ProxyTopology`,
  begins with `onbehalf::enforce(context)` before any side effect, like every existing handler in
  `agent_service_impl.cpp` and `gateway_service_impl.cpp`. Direct `ReportTopology` then calls
  `reject_revoked_peer(context, "report_topology")`, as `ReportInventory` does
  (`"report_inventory"`).
- Both paths call the one shared parser, `FleetTopologyStore::parse_fleet_snapshot_json`. After D10
  there are exactly two callers.
- **Session resolution.** `ProxyTopology` resolves the session through the route directory
  exactly as `ProxyInventory` does (`resolve_sessions` in `gateway_service_impl.cpp`): a degraded
  read with a local hint resolves; an unknown, ambiguous or unhinted-degraded id is refused
  `UNKNOWN_SESSION`, and the agent retries with its backoff (below).
- The trust boundary is unchanged: `agent_id` comes from the resolved session, and `os` from this
  replica's installed `AgentSession` for that agent, never from the report. A replica that resolves
  the id but has no installed session for the agent yet (its reattach has not landed) also refuses
  `UNKNOWN_SESSION`.
- The 2 MiB and 4096-row caps are checked before parsing.
- **Audit.** The three verbs stay, and each is written by named paths only:
  - `topology.push.first`: the first accepted report per agent per server process lifetime. A
    re-claim of a retained slot is not a push and writes none.
  - `topology.push.rejected` (`result=denied`): a report rejected `IP_CONFLICT` in `push_snapshot`
    (detail `reason=ip_conflict`), and a heartbeat-driven re-claim conflict (D6,
    `reason=reclaim_conflict`). The detail keeps today's `claimant`, `ip` and `owner`, each through
    `sanitise_for_audit`.
  - `topology.push.evicted_for_cap` (`result=warning`): a cap eviction when a new agent's slot is
    installed (D6).
  - **Rejections before the store write no row.** `PARSE`, `DIGEST_MISMATCH`, `OVERSIZE` and
    `UNKNOWN_SESSION` are refused before `push_snapshot`, as a parse failure is today. They are
    counted on `yuzu_viz_topology_report_rejected_total{via,reason}` (D13). They say nothing about
    another agent's claim, which is what the audit chain records.
  - **Volume.** An honest agent retries an `IP_CONFLICT` only after a full floor (below), and the
    server's resync for it is suppressed meanwhile (D6), so it writes about one `rejected` row per
    12-18 minutes at most. A re-claim conflict happens at most once per reconnect. A sender that
    ignores the retry rule is bounded only by the gateway's permit pool and the server's handler
    rate, as today. No per-agent audit rate limit is added; the code already records
    threshold-based audit as a follow-up (`fleet_topology_store.cpp`).

**Gateway:**
- a `report_topology/2` handler in `yuzu_gw_agent_service.erl`, admitted like `report_inventory/2`
  (`yuzu_gw_heartbeat_admission:admit_inventory/2`) but with its **own** permit pool;
- a 2 MiB message cap for this route. That is new mechanism: today `max_message_bytes` is a
  per-listener limit only (the listener's `limits`, 4 MiB in `gateway/config/sys.config`, read once
  in `yuzu_grpc_stream_h:start/3`). The route table (`yuzu_grpc_route`) gains an optional
  per-route `max_message_bytes`, and `yuzu_grpc_stream_h` uses the smaller of it and the listener's
  limit once the route is looked up, before any request DATA is read. `yuzu_grpc_frame:read/3` then
  refuses an over-cap message as soon as its 5-byte header is in, before any of its body is
  assembled;
- forwarding via `ProxyTopology` on the existing upstream channel, as `report_inventory/2` forwards
  through `yuzu_gw_upstream:proxy_inventory/2`. The gateway has one upstream
  and no per-session replica routing; the server resolves the session (above);
- **no buffering**: an unforwardable report fails `UNAVAILABLE` and the agent retries.

**Peer authorization.** `ProxyTopology` is a new gateway-upstream RPC. It gets an explicit
`GatewayPeerGuardedService` override (`server/core/src/gateway_peer_guard.hpp`) that calls
`gateway_peer::decide` first, an `rpc` label (`proxy_topology`, D13), and a test row. When ADR-0074 D1 moves gateway and
server from pins to CA trust plus identity plus revocation, this RPC follows the same admission as
every other upstream RPC; it adds no path of its own.

**Collect after large requests.** `yuzu_grpc_stream_h` collects the connection process after any
single request of 64 KiB or more, not only after 1 MiB cumulative. The body still crosses the agent's
long-lived connection process and its TLS receiver, because the unary shares the agent's HTTP/2
connection. So this ADR saves by **rate**, not location, and the collection stops the rare body from
lingering.

**Agent send rules.** A per-connection topology sender mirrors the daily-sync thread (its own stub,
joined on disconnect). These reasons make a report due:
- **CHANGED:** the latest digest differs from the last accepted one; delay uniform 0-10 s.
- **REFRESH:** the floor expires; drawn uniformly from 12-18 min, restarted on every accepted
  report.
- **STARTUP:** first report of the process; delay uniform 0-60 s, drawn at process start.
- **RESYNC:** on `__resync__.topology` (D8); delay uniform `[0, window_s]` from the command.

**Pending reasons coalesce.** The sender keeps a set of pending reasons, each with its due time.
- It sends once, at the earliest due time, and that one send satisfies every pending reason. The
  report's `reason` is the highest pending one: `RESYNC`, then `STARTUP`, then `CHANGED`, then
  `REFRESH`. So the first run after start, which is both STARTUP and CHANGED, sends one body.
- **Never without a body.** It sends only once the pump has published a successful run, and it
  always sends the latest published record whole (D5). A reason that falls due earlier waits for
  the first body, so a STARTUP drawn at 10 s with a first run at 40 s sends at 40 s.
- **An empty digest is treated like `DISABLED`:** no report is sent, and the server asks for none
  (D6). A `__resync__.topology` that arrives before the first body is armed and answered by the
  first report; the server sends one only after it has seen a non-empty digest, so it never
  repeats a request the agent cannot answer.

**Sender lifecycle.** The sender is a per-connection background thread, and it follows the daily-sync thread's contract exactly (`agent.cpp`, `sync_thread_`):
- **Waits are stop-interruptible.** Every wait (a reason's delay, the floor, a back-off) is a
  sliced sleep of at most 2 s that checks its stop flag and a wake flag on every slice, as the
  daily-sync loop checks `sync_wake_`. A condition variable is equally acceptable. No wait is a
  single long `sleep_for`.
- **Every `ReportTopology` has a deadline and is cancellable.** It runs with a bounded deadline
  (30 s, as `ReportInventory`'s) and publishes its `grpc::ClientContext` through a `CtxSlot` on a
  new `topology_ctx_` under `ctx_mu_`, so teardown cancels it through `cancel_ctx()`, the one
  locked chokepoint. A stalled 2 MiB report therefore cannot hold a join.
- **Stopped, cancelled and joined in the same places as `sync_thread_`.** At the per-connection
  teardown after the read loop ends, it sets the sender's stop flag, calls
  `cancel_ctx(topology_ctx_)`, then joins. `quiesce_run_workers()` does the same. `stop()` cancels
  `topology_ctx_` next to `sync_ctx_`. The lock is never held across a join.
- **`__resync__.topology` reaches it only through a member atomic plus wake**, the `sync_wake_`
  pattern: the Subscribe reader thread stores the request and `window_s` and sets the wake flag. It
  never calls into the sender or touches its state. The agent answers FAILURE when no sender thread
  is running on this connection (D8).
- A new connection starts a new sender, which keeps the process-wide "last accepted digest" and
  the STARTUP-done flag but no pending reasons.

It does not send on reconnect; the heartbeat digest lets the server decide. Failures back off
exponentially with full jitter (base 15 s, cap 15 min), drawn through D9's shared jitter helper. `UNIMPLEMENTED` is logged once per
connection, counted, and retried only at the floor; it is never a fallback. `IP_CONFLICT` waits a
full floor.

**Why a 15-minute floor.** Liveness no longer depends on body arrival (D6). The floor's only job is to
bound a defect that keeps the digest constant while rendered content changes: a misclassified field,
or a lost ack. A visible mismatch is already caught within one heartbeat plus `kReportGrace`.
Fifteen minutes:
- keeps that blind window well inside Echo's one-hour connection history;
- is three times the IP-claim window;
- is a minutes-scale refresh, consistent with how commercial endpoint platforms refresh host details.

At 10k agents with 150 KB bodies, the floor costs about 1.7 MB/s fleet-wide, against about 50 MB/s
today.

### D8. Resync: a reserved Subscribe command, `__resync__`

The server needs a way to tell one agent "send me your full tag set" or "send me your topology"
without per-agent gateway state. Five options were weighed:

**(a) Piggyback the verdict on a synchronous response.**
- `HeartbeatResponse` is answered locally by the gateway, so it cannot carry the verdict without
  per-agent gateway state.
- `TopologyAck` (the proxied `ReportTopology` response) is synchronous end-to-end, but it reaches
  only agents that are *sending a body*. A quiet agent, or one with `--no-topology`, never asks, and
  tag divergence is independent of topology.
- A new small jittered "check" unary (agent sends its digests, server answers with the verdict)
  works without gateway state. But it adds a proxied round trip per agent per check interval, so
  convergence latency equals that interval. To converge within a minute it costs about 1,700
  unaries/s at 100k agents, steady, forever, to serve a condition that is rare outside restarts.
- **Rejected.**

**(b) A reserved Subscribe command.** Server to agent, on the stream every agent already holds open,
relayed by the gateway like any command (no new gateway state).
- The cost, re-weighed honestly:
  - one row per command in the agent's `CommandDedupStore` ring. The ring is a bounded, clock-free
    rowid ring over terminal rows (`kMaxDedupRows`, 20,000), so the cost is transient. Each
    `__resync__` does take one terminal slot, and so shortens by one command the window in which
    ADR-0074 D5's replay bar can rely on the ring. The per-agent intervals below cap that at one
    `tags` per 60 s and one `topology` per 5 min, and only while the agent diverges;
  - one capability-catalogue row per action with an `ExecuteGate` (compile-time, once);
  - one `command_execution` record per dispatch, written by `build_classified_command` like every
    other dispatch: a Postgres upsert on the issuing replica, made by the resync issuer off the
    heartbeat path (below). It is kept, because the Forensics provenance rule needs one record per
    dispatch;
  - one id-prefix skip in `notify_exec_tracker`;
  - a small `CommandResponse` relayed back up, and dropped at ingest (below): no `ResponseStore`
    row and no provenance lookup.
  - **Combined Postgres rate after a server restart.** A reattach costs about four Postgres
    operations (enrollment read, route CAS, record read; D14; and the `announce_connected` route
    write of the CONNECTED re-announce that follows it) at up to `--reattach-rate`, and each
    issued resync one record write at up to `--tag-resync-rate` plus `--topology-resync-rate`
    (plus one kill-switch read per issuance, inside `build_classified_command`). At
    the defaults, overlapping, that is up to about 12,400 operations per second per replica (four per reattach, two per issuance; from
    ADR-0074 wave 2 each reattach adds the `challenge_pending` clear on the route row and the
    challenge's own record, so six, about 16,400 per second; the challenge is a protective pair,
    so it makes no kill-switch read) against
    the default `--postgres-pool-size` of 16. Agents that re-register instead (`NO_RECORD`) add one
    registration-record transaction each (D14). It is unmeasured. It is to be measured against the
    pool size alongside ADR-0074's wave-2 measurement of a mass re-enrollment after an outage,
    before the defaults are relied on.
- It is paid **only when divergence occurs**: after a server restart, replica change, upstream
  outage or real loss. It is zero in steady state.
- Latency is one stream hop.
- **Adopted.**

**(c) Agent-driven self-healing:** a jittered periodic full set, with no server signal.
- Bandwidth is trivial: about 4 KB per agent per period.
- But the period *is* the worst-case divergence and post-restart latency. At 15 min, state-derived
  fleet gauges, Guardian generation reconcile and the corruption sink would run on missing data for
  up to 15 min after every server restart.
- At 1 min, the full set rides every second beat, and the gateway decodes about half today's tag
  volume, which forfeits much of the saving.
- **Rejected as the mechanism.** It is also not added as a backstop: the digest checks every beat,
  so (b) is triggered whenever a backstop could have helped.

**(d) Lean on reconnection.** A full set already goes with every Register, so the server could
force a reconnect. That tears down the connection, costing the gateway a TLS handshake and per-agent
process churn, to fix a 4 KB discrepancy. **Rejected.**

**(e) Extend `__sync__.now`** (ADR-0016 update) instead of adding a name: either `tags` and
`topology` as further `source` values of `now`, or as further actions of `__sync__`. What D8 does
share with it is listed under *Mechanism*: the system caller, `send_system_reserved`, a
`SystemReservedPush` enumerator per action, the id-mint convention, the dedup-claimed branch and the
pure decision function. What it cannot share:
- **As sources of `now`.** `decide_sync_now` (`agents/core/src/sync_now_decision.hpp`) arms
  `SyncScheduler::request_now` and answers FAILURE when the scheduler is not running, so a tag
  resync would be refused on every `--inventory-disable` agent, and its sources ship over
  `ReportInventory` from the scheduler thread, while tags ride the heartbeat and topology its own
  sender. `__sync__.now` is also operator-reachable: the hardware sync routes gate the operator and
  then dispatch it as the system, with an operator-chosen `source` (`hardware_routes.cpp`, the
  `kSources` check), so a tag or topology source would either widen that route or need a deny-list
  in it.
- **As further `__sync__` actions.** `__sync__-` ids are an operator-queryable namespace: the
  hardware sync-status route accepts any command id starting `__sync__-` (`hardware_routes.cpp`,
  about l.345), and `__sync__.now` replies are ingested and tracked. A resync is neither: its ids
  are skipped by `notify_exec_tracker` and its replies are dropped at ingest by plugin name
  (below). Sharing the name would turn both into prefix-and-action carve-outs inside a namespace an
  operator route reads.
- **Rejected**, on those grounds; the separate name costs one `kReservedPluginNames` entry and one
  branch in the reserved-name dispatch.

**Mechanism.**
- **Reserved name `__resync__`**, actions `tags` and `topology` (parameter `window_s`, default 60).
  It is handled in the agent's Subscribe command loop alongside `__sync__` (`agent.cpp`, the
  reserved-name dispatch, `__sync__` at about l.3660-3710 at `origin/dev` of 2026-11-15). The decision logic is a pure, unit-tested function,
  like `agents/core/src/sync_now_decision.hpp`.
- **Dedup.** The command is **dedup-claimed**; only `__guard__` bypasses the claim (ADR-2002 WS-0).
  `record_command_terminal` runs **before** the stream write.
- **Agent handler.** It runs inline on the Subscribe reader thread, as `__sync__`'s does. It only
  arms a request and wakes the thread that acts on it, records the terminal, and writes the
  response. It never sends tags or a body itself.
  - `tags` sets a member atomic that the heartbeat thread reads. SUCCESS means armed.
  - `topology` stores the request and `window_s` in a member atomic and sets the sender's wake flag
    (the `sync_wake_` pattern, D7). SUCCESS means armed. With no running topology sender
    (`--no-topology`, or none yet on this connection) the answer is a FAILURE terminal.
  - An unknown action is a FAILURE terminal.
- **Agent response.**
  - `tags`: the heartbeat thread sends `full = true` on **every** heartbeat until two full
    heartbeats have been acknowledged after the request. There is no extra RPC, because the
    heartbeat is already jittered. Keep-newest coalescing (D4) can replace one full heartbeat with a
    newer one before a flush; repeating the full set means a single coalescing cannot lose it, and
    the gateway stays opaque. It is not a guarantee under a sustained upstream outage: a full set
    that is still lost leaves the agent `no_base` or `diverged`, and the server asks again after the
    per-agent interval.
  - `topology`: the topology sender sends `RESYNC` after a uniform delay in `[0, window_s]` (D7).
- **Ownership on the agent.** The delta base (the last acknowledged state set and its digest) is
  owned by the heartbeat thread: only it reads or writes the base. The `tags` request is a
  generation counter: the reader thread increments it; the heartbeat thread records the
  generation it is serving and stops sending full sets only after two acknowledged full
  heartbeats started after the latest generation, so a second request arriving during the
  sequence restarts it rather than being absorbed. A new connection resets the base to the
  Register's full set (D2) and treats every request as served.
- **Reserved name on the agent.** `__resync__` is added to `kReservedPluginNames`
  (`agents/core/include/yuzu/agent/plugin_loader.hpp`, #822), so no plugin can claim the name.
- **Server.**
  - Command ids are minted `__resync__-<action>-<epoch seconds>-<random hex>`, the reserved-literal
    convention `mint_sync_now_command_id` uses for `__sync__-now-` (`server.cpp`). An id is never
    derived from the agent id or from a previous id. `notify_exec_tracker` skips the
    `__resync__-` prefix like `polchk-` and `preflight-` (`server/core/src/agent_service_impl.cpp`):
    no tracker row, no SSE, not in the executions drawer. Every issuance mints a fresh id, because
    an agent answers a repeated id from its dedup ring without acting on it again.
  - The pairs `(__resync__, tags)` and `(__resync__, topology)` are two rows in
    `server/core/src/capability_decls/core_dispatch_capabilities.hpp`, the fragment for dispatches
    the server issues itself: `system_reserved = true`, ReadOnly, `ExecuteGate::None`. The change
    updates that array's size, the file comment's row list, and the docstring of
    `tests/test_capability_catalogue_complete.py`.
  - Operator surfaces (REST `/api/command`, MCP `execute_instruction`, workflows, dashboard) are
    refused centrally: `classify_and_authorize_dispatch` (`agent_registry.hpp`) denies any
    non-system caller a `system_reserved` row. No per-surface rule is added. That catalogue flag is
    the one enforcement site; "system-only" rests on it, not on a reserved-name rule
    (`reserved_definition_id.hpp` reserves instruction-definition id prefixes, `mcp.` and
    `guardian.`, and is not involved). A test dispatches each pair as an operator through the
    shared dispatch chokepoint and asserts the refusal.
  - **Contained devices.** A `SystemReservedPush` passes the containment gate by the SCOPE OF THE
    BYPASS rule in `dispatch_confined_arms.hpp`, so a quarantined device is sent `__resync__` like
    any other: it only arms a full-tag heartbeat or a topology report and runs no code
    (*Security*).
  - They are built with `build_classified_command(DispatchCaller{.system = true}, ...)` and sent
    with `send_system_reserved` to the agent's own stream, as `__sync__.now` is. For a gateway
    agent, today's `send_system_reserved` goes through `AgentRegistry::send_to`, which pushes the
    frame onto the shared `gw_pending_` queue that the next `forward_gateway_pending()` from any
    caller drains. So the issuer uses a `send_system_reserved` variant: still the single
    system-reserved door, the same enumerators and the same `sent`/`undelivered` metering on
    `yuzu_server_system_reserved_push_total`, and it keeps one copy of the door's checks: the
    variant is a refactor of `send_to`, not a re-listing of it. `send_to`'s session lookup and its
    checks (the #5294 per-OS withhold, `tag_is_valid`, the `gateway_capability_missing` deny for a
    gateway without `kGatewayWireCapabilityDispatchTagV1`, the `cluster_id` stamp, `wire_for`) are
    extracted into one function that `send_to` and the variant both call; the variant then hands a
    gateway session's frame to the issuer's own batch, never to `gw_pending_`. A test asserts a
    resync never appears in `drain_gateway_pending()`, one that a gateway lacking the dispatch-tag
    capability is denied on the issuer path, and one that a per-OS-switched agent behind a gateway
    is refused on the issuer path. Gateway resyncs therefore do **not** go through
    `forward_gateway_pending`: that path starts one untracked,
    detached thread per command, holds a `SendCommand` open for up to 300 s with three retries,
    and is never joined at stop (#3279). At the issuer's rates, with the per-agent re-issue while
    an agent stays diverged, a slow or blackholed gateway management plane would turn a resync
    wave into unbounded thread growth, starve command and containment forwarding on the same path,
    and make the issuer's bounded shutdown false. The issuer forwards gateway resyncs itself:
    - per pass, one `SendCommand` per gateway cluster per action, carrying that pass's agents in
      `SendCommandRequest`'s repeated `agent_ids`. The message carries exactly one `command`
      (one `CommandRequest`, `management.proto`), so the granularity is one command per forward:
      the issuer builds it once per (cluster, action) forward with `build_classified_command`, as
      `push_sync_now`'s fan-out does, and one fresh command id, one kill-switch read and one
      `record_command_dispatch` record cover every agent in the forward. A direct-connected agent's
      issuance builds its own command, with its own id and record. Today's
      `forward_gateway_pending` sends one agent per `SendCommand`, so the multi-agent shape is new
      here. An empty `agent_ids`
      means broadcast to every online agent (`management.proto`), so the issuer never sends a
      forward with an empty list: a cluster with no agents left after filtering is skipped for the
      pass, enforced by a unit test on the pure batching function. A forward carries at most 2,000
      agent ids, so one message stays well under the listener limit (the agent's dedup is
      per agent, so one id per pass suffices), from a bounded set of forwarder threads the issuer
      owns and joins at stop, at most 8 in flight per replica (a fixed bound, unmeasured; slice 10
      measures it);
    - `SendCommandRequest.timeout_seconds` of 10 and no retries: the agent's next diverged
      heartbeat re-marks it. The gateway's router keeps a forward's fan-out state for
      `timeout_seconds` (unset means its 300 s default) whatever the caller's own deadline, so
      without it the server's bound would not bound the gateway. The client deadline is 15 s,
      a margin over `timeout_seconds`, so a forward with a silent target normally ends on the
      gateway's own fan-out timeout (a clean end of the stream), not on `DEADLINE_EXCEEDED`. The
      gateway enforces the deadline itself (`yuzu_grpc_stream_h`'s `arm_deadline`), ending the
      call at the deadline less min(1 s, a tenth), 14 s for 15 s, timed from stream start, while the
      router's 10 s timer starts only after the request has arrived and been dispatched, so the
      margin is about 4 s less request arrival and router queueing;
    - the forwarder reads the response stream to its end. It accepts a frame only if its
      `agent_id` is in that forward's set; a frame for any other agent is refused as
      `agent_mismatch` (the HA WS-4 forgery check, as `classify_gateway_forward_response` does
      for one expected agent today, here against a set), counted once per forward rather than once
      per frame. The two gateway-synthesised per-agent failure frames (FAILURE, exit code -1,
      output `not_connected` or `agent_disconnected`, the pair `classify_gateway_forward_response`
      recognises) are counted per agent and are `send_failed`; the classifier's test covers
      both. The frames are `__resync__` replies, which
      ingest drops (below), so the forwarder drops them itself and never calls
      `process_gateway_response`. A unit test on this pure classifier covers a 2,000-id forward
      with one silent target and one foreign frame;
    - outcomes are per agent, never per forward: an agent the stream answered for with a reply,
      or that was not reported `not_connected` or `agent_disconnected` before a clean end, is
      `sent`; such a reported agent is `send_failed`. On a transport failure (an upstream error,
      or `DEADLINE_EXCEEDED`), agents the stream already answered for stay `sent` and the rest are
      `send_failed`, a set that can include agents that were delivered. One slow agent therefore
      normally does not turn the delivered agents of its forward into `send_failed`; when it
      does, the next diverged heartbeat re-marks only those still diverged;
    - no re-issue to an agent while an earlier forward for it is in flight; a mark above the
      in-flight bound stays `deferred`;
    - at most one forward in flight per (cluster, action): a cluster's marks stay `deferred` while
      its forward is in flight, so one cluster with a dead management plane holds at most 2 of the
      8 slots and never blocks resyncs for the other gateways on the replica;
    - `forward_gateway_pending` and #3279 are unchanged for every other command.

    The `build_classified_command` call is a `DispatchCaller` construction, of the existing system
    kind; it threads no operator authority and adds no `approval_provenance`
    stamping site. It is not a fleet dispatch. `SystemReservedPush` gains two enumerators, one per
    action (`resync_tags` labelled `__resync__.tags`, `resync_topology` labelled
    `__resync__.topology`), because each enumerator maps to one `plugin.action` capability label
    on `yuzu_server_system_reserved_push_total` (`system_reserved_push_label`). That also means
    growing the `kSystemReservedPushes` array (the boot pre-seed) from 4 to 6 and adding each
    enumerator's entry to the SCOPE OF THE BYPASS list in `dispatch_confined_arms.hpp`, which that
    header requires of every new enumerator. The `echo_fleet_snapshot` enumerator loses its only
    caller with D10; it stays as a zero series (removing it is a subtraction from a closed label
    set operators may query), and its SCOPE OF THE BYPASS entry is marked as having no caller
    since this ADR.
  - `__resync__` is **not** in the protective set. A whole-action kill switch on it refuses it;
    that is counted `send_failed`, and divergence persists until the next permitted issuance. A
    degraded enablement store is told apart from a set switch by the issuer's tri-state read, which ends the
    pass with the marks counted `deferred` (below), never `send_failed`. A per-OS kill switch is
    honoured: `send_to` applies the per-OS withhold to every caller, `send_system_reserved`
    included (#5294, enforced at send time against the session's OS), and the variant calls the
    same check. A withheld agent is refused and counted `send_failed`, left out of any gateway
    forward, and re-marked by its next diverged heartbeat. The withhold is applied at send time,
    after `build_classified_command` has already made its kill-switch read and written a
    `command_execution` record, so each refused issuance of a direct agent costs two Postgres
    operations and a record for a command never sent. A withheld gateway agent costs nothing of
    its own: it is left out of a forward whose two operations and record are paid once; only a
    forward whose agents are all withheld still pays them and is then skipped as empty. A per-OS refusal therefore backs that agent off as a
    `rejected` outcome does: its per-agent interval doubles for each consecutive per-OS refusal,
    to a cap of 15 min, and resets on the agent's next successful send. So after an operator
    clears the switch, a long-withheld agent is re-issued only when its backed-off interval
    elapses: convergence after the clear can lag by up to 15 min per agent, which the runbook
    states. At the cap, W withheld
    agents cost W / 900 issuances per second (about 56/s for W = 50,000), rather than W / 60 for tags (W / 300 for topology), so
    a switch held during an incident leaves the issuer's throughput to the other agents and does
    not load the pool. The refusals still hold the backlog alert's `send_failed` branch true,
    which is the intended signal that an operator switch is blocking convergence.
  - **Ingestion only marks.** A heartbeat that requests a resync (D3, D6) adds the agent to a
    per-replica pending set: one entry per agent and action, deduplicated, so the set is bounded by
    the agents whose heartbeats reach this replica (gauge `yuzu_server_resync_pending{action}`).
    Ingestion does no Postgres work and no send for it (the D6 re-claim audit is queued to the
    issuer too), so a resync adds nothing to a batch's
    #5686 per-batch Postgres budget or to the gateway's 5 s BatchHeartbeat call timeout
    (`yuzu_grpc_client`'s default, per the `yuzu_gw_heartbeat_buffer.erl` header). A slow pool
    cannot push a batch past the timeout and make the gateway resend it.
  - **A per-replica issuer drains the set** on its own thread, at the configured rate and per-agent
    interval. It is not leader-gated: the replica that lacks the state is the one that must ask.
    Each drain pass is one loop with one `DispatchRecordLatch` (`dispatch_record_policy.hpp`), so
    each record write (one per direct agent, one per gateway forward) uses the 250 ms fan-out lease
    budget. `build_classified_command` also reads
    the kill-switch decision from `PluginConfigStore` on every call (a lease and a select, failing
    closed, never memoized: the emergency-stop contract), and the issuer does not change that, so
    each issuance costs that read as well as its record write. `kill_switch_decision` cannot tell
    a switch that is set from a degraded store (both deny), so when a pass is denied the issuer
    classifies the denial with the tri-state `PluginConfigStore::get_kill_switch` read
    (`std::expected<KillSwitchEntry, Error>`), which has three outcomes: a switch that is set is
    `send_failed`; an `Error` (a degraded store) ends the pass; and an entry that reads
    `enabled = true` means the first read was the degraded one (the switch is not set, so the
    denial came from a store failure), which also ends the pass. A failed record write ends the
    pass too. A pass that ends leaves the remaining marks in the set, counted `deferred`, never
    `send_failed`, rather than sending the rest with skipped records. The classifier is a pure
    function with a unit test for all three outcomes. A Postgres outage therefore delays resyncs and never
    blocks heartbeat ingestion.
  - **The issuer's lifecycle.** The issuer is a `ServerImpl`-owned thread with a stop flag. Its
    rate and between-pass waits are condition-variable waits the stop flag wakes, so it never
    sleeps through a stop. `stop()` and `~ServerImpl` set its stop flag at the start of `stop()`,
    as `auth_db_->request_stop()` is today, so its wind-down and stop-time drain run alongside the
    existing roll-up joins rather than after them; a mark made after the flag is set is dropped.
    They join it after the gRPC services have stopped (so ingestion can no longer mark) and
    before the registry, `plugin_config_store_`, the execution tracker, `audit_store_` (the
    re-claim audit drain), `gw_mgmt_pool_` (its own gateway forwarders) and the Postgres pool it
    calls. On stop it cancels its in-flight forwards (`ClientContext::TryCancel`) before joining
    them. Each forwarder owns its `ClientContext` for the RPC's whole duration and registers a
    pointer to it in an issuer-owned in-flight table under one mutex; it checks the stop flag
    under that same mutex and refuses to start the RPC if the flag is set, and it removes its entry
    under that mutex before the context is destroyed. The stop sweep sets the flag and calls
    `TryCancel` only while holding that mutex, so it never cancels a context that has finished or
    been destroyed, and a forwarder starting during the stop never begins an uncancelled RPC. The
    slice-6 shutdown test races a stop against forward completion under TSan. Shutdown latency is
    bounded by the longest in-flight Postgres call plus the re-claim audit drain (D6). The longest
    in-flight call is not the 250 ms record lease: a pass can be inside the kill-switch read
    (`get_kill_switch`'s 1.5 s read lease), the record insert, or a steady-state re-claim audit
    write (a 4 s write lease), and outside the drain each runs its statement under the pool's
    defaults, a 10 s `lock_timeout` and a 30 s `statement_timeout` (`pg_pool.hpp`; the
    `record_command_dispatch` comment in `server.cpp` reports a lock-blocked upsert measured at
    10.04 s). The drain's 1 s `SET LOCAL statement_timeout` bounds only the drain's own writes, and
    it needs a transaction to bind to: `AuditStore::log` runs on an autocommit lease, so the
    drain writes through a narrow `AuditStore` method that owns the lease (4 s), the transaction
    and the timeout: one transaction per row through `PgPool::with_txn_for`, whose callback runs
    `SET LOCAL statement_timeout = 1000` and then `log_in_txn` and returns false on failure, so
    the pool rolls back only that row, which stays queued with every row after it; after each
    committed row the method calls `count_committed`, as `log()` does. A lease that starts a
    fresh connection inside its acquire deadline can add the pool's 10 s `connect_timeout_s`
    (`try_acquire_for`'s documented worst case, which `kRegistryAuditRundownBound` in `server.cpp`
    already counts for the same 4 s lease). The drain starts no write after 5 s and can overrun
    that by one write (4 + 10 + 1 s). The issuer's own worst case is therefore about
    (4 + 10 + 30) + 5 + (4 + 10 + 1) = 64 s from its stop flag. Because the flag is set at the
    start of `stop()`, that runs alongside the sequential roll-up joins (up to 120 + 60 = 180 s,
    which `yuzu-server.service` sizes the 210 s `TimeoutStopSec` and the compose
    `stop_grace_period` for) and adds to the stacked shutdown only what is left of it when its
    join is reached; it is not a new sequential stage after them. Slices 6 and 8 size their
    shutdown assertions on the 64 s figure, slice 8 measures it, and slice 10 restates the
    stacked shutdown figures in `docs/user-manual/upgrading.md`, `docs/user-manual/server-admin.md`
    and the `yuzu-server.service` comment with the issuer included; the forwarders' 15 s
    deadline does not add to it because they are cancelled first. The slice-6 shutdown test also
    stops during an in-flight forward; slice 8, which adds the re-claim audit queue, adds a stop
    during the audit drain. The pass swaps the pending set out under the set's mutex and never holds
    that mutex across `build_classified_command`, a Postgres call or `send_to`, so ingestion's
    mark never waits on Postgres. The pass is a new background job: it gets a
    `background_jobs.hpp` row (WS-10; a diff against that array, never a silent addition),
    `BackgroundJobClass::ReplicaSafe`, never leader-gated (above), and a
    `YUZU_ASSERT_BACKGROUND_JOB` site.
  - **Marks leave the set.** A mark is removed when its resync is sent, when its condition no
    longer holds at issue time (the full set or the body has landed), when the agent's session on
    this replica ends (`mark_disconnected` on `removed_current_session`, D6), and when the issuer
    finds no installed session for the agent: a mark for an agent this replica has no installed
    session for (after a restart, until its reattach lands, D14) is dropped, not deferred, because
    the agent's heartbeats re-mark it on every beat once its session is installed. So the set is
    bounded by the agents with an installed session here, and an agent that leaves never holds the
    backlog alert's first branch true. `deferred` is kept for the rate, the per-agent interval and
    Postgres refusals only. Only a send attempted on an installed session is ever `send_failed`.
  - **The reply is dropped at ingest.** Like a solicited `__guard__` reply on the direct Subscribe
    loop (`agent_service_impl.cpp`, about l.1561-1569), a `__resync__` reply is dropped on both
    ingest paths before the provenance lookup: no `ResponseStore` row and no
    `resolve_response_provenance` call. The drop keys on the response's plugin field
    (`resp.plugin() == "__resync__"`), as the `__guard__` drop does, never on a prefix of the
    command id the agent echoes, which the Forensics tier forbids parsing at ingest; the call count
    `tests/test_forensics_tier_wiring_lexical.py` pins is unchanged. The acknowledgement that matters is the `full = true`
    heartbeat or the topology report, not the reply.
  - Under ADR-0074 D5 every command is server-signed and every result agent-signed; `__resync__` is
    a command like any other and takes no exemption. D5 binds each command signature to its agent
    id, so one signed `CommandRequest` cannot serve a multi-agent forward once D5 wave 2 lands: the
    gateway forward must change shape before then, and this ADR does not choose how (open
    point 20). Either change is additive (no proto subtraction).
- **Rate limits** (per replica, applied by the issuer). A mark over the rate stays in the set for a
  later pass and is counted `deferred`; nothing is dropped permanently, because divergence persists
  until fixed.
  - **Figures are per replica.** Issuing takes N / r seconds, where N is the number of agents
    whose heartbeats reach that replica and r is min(configured rate, 1 / (kill-switch read +
    record-write latency)) for direct agents: the issuer is one thread, and each issuance makes two
    synchronous Postgres operations in `build_classified_command` (the kill-switch read, then the
    `record_command_dispatch` insert, each a lease and one statement). At 0.5-2 ms per operation
    that is about 250-1,000 issuances per second, below the 2,200/s the two defaults add up to at
    any latency in that range, so issuing tags for N = 100,000 takes about 100-400 s, not 50 s.
    For gateway agents those two operations are paid once per forward, not per agent, and the
    bound that applies is the forward's: one forward in flight per (cluster, action) that
    lasts until its slowest target answers or its 10 s timeout, so one cluster issues at most
    2,000 agents per forward duration, about 200 agents/s when any target is silent (about 500 s
    for a single-cluster fleet of 100,000). The figures below are upper-rate figures that assume
    the configured rate is reached; slice 10
    measures the issuer's real throughput, and if it falls short the convergence times grow in
    proportion. Every figure here is for N = 100,000 on one replica. Both defaults are unmeasured
    (see the combined Postgres rate above).
  - `tags`: `--tag-resync-rate`, default 2000/s, at most one per agent per 60 s. A full set is about
    4 KB. Issuing takes about 50 s for N = 100,000, but tags converge in about **two minutes**: the
    first heartbeat after a restart (up to 36 s) marks the agent, issuing drains over about 50 s,
    and the full set rides the agent's next heartbeat after delivery (up to 36 s more).
  - `topology`: `--topology-resync-rate`, default 200/s, at most one per agent per 5 min. N / 200 s:
    about 8 min for N = 100,000, at about 30 MB/s of body ingest.
  - **Per-agent backoff after `rejected`.** The per-agent `tags` interval starts at 60 s and doubles
    for each consecutive `rejected` outcome, to a cap of 15 min. An accepted payload resets it. A
    `diverged` or `no_base` outcome keeps the 60 s interval.
- **Loss.** A command that cannot be sent (no stream) is not retried by itself. The agent's next
  diverged heartbeat marks it again, and it is issued after the per-agent interval. An agent whose stream is down
  reconnects, and its Register carries the full set anyway (until ADR-0074 wave 2; from then the
  Register's tags are ignored and the full set arrives through the resync after the session's
  challenge verifies, D16).

**Direct-connected agents use the same command.** There is one mechanism, not a response flag on one
path and a command on the other.

### D9. Jitter: no clock-aligned periodic work

| Timer | Value |
|---|---|
| Heartbeat | 30 s, each sleep uniform ×[0.8, 1.2]; first beat after connect uniform [0, 30 s]. The cadence is unchanged so the interval tags keep their meaning. Rates divide by measured `steady_clock` elapsed (`agents/core/src/net_quality_sampler.cpp`), so jitter does not bias them. |
| Topology pump | 60 s, each sleep uniform ×[0.8, 1.2]; first run uniform 5-65 s. Flags: `--topology-interval` (30-900 s; the base value rides every heartbeat as `TopologyDigest.pump_interval_s`, D5) and `--no-topology` (no pump; `DISABLED` on the wire). |
| Change report | uniform 0-10 s after change |
| Refresh floor | uniform 12-18 min |
| Startup report | uniform 0-60 s |
| Resync report | uniform `[0, window_s]` from `__resync__.topology`, default 60 s |
| Server `kReportGrace` | 120 s |
| Agent reconnect backoff | unchanged by this ADR: decorrelated jitter, `min(300, uniform[1, 3 × previous])` s (`agents/core/include/yuzu/agent/reconnect_backoff.hpp`, #5990, HA WS-13). An earlier draft of this row proposed full jitter over a `min(2^n, 300)` ladder; that ladder (whose exponent clamped at 8, so its ceiling was 256 s) is already gone. |
| Topology report failure backoff | full jitter, base 15 s, cap 15 min (D7) |

Every timer is re-drawn per cycle. None is derived from wall-clock boundaries.

**One jitter helper.** Every new agent timer in this table draws through one pure header,
`agents/core/include/yuzu/agent/jitter.hpp`, written in the style of `reconnect_backoff.hpp`: no
I/O, no clock, no platform dependency, and the random source **injected** with the same
`uniform_in(lo, hi)` shape `ReconnectBackoff::next` takes, so each timer is unit-tested without
waiting. It offers two functions, a multiplicative spread (`base × uniform[lo, hi]`, the heartbeat
and pump sleeps) and a window draw (`uniform[lo, hi]`, the first beat, the startup, change, floor
and resync delays), plus the full-jitter capped exponential the topology sender's failure backoff
uses. The agent owns one seeded engine, seeded as the reconnect jitter's is (`agent.cpp`, OS entropy
with the logged clock fallback). It does not re-home the existing sites: `sync_scheduler.cpp`'s
offsets are a **stable** per-(agent, source) FNV hash by design (a deterministic spread, not a
random draw), `reconnect_backoff.hpp` owns its own stateful scheme, Guardian's maintenance jitter is
ADR-0021's, and the gateway's (`yuzu_gw_mgmt_crl_source:jittered_ms/2`,
`yuzu_grpc_client_channel`) are Erlang. A later change that touches one of the agent-side random
draws moves it onto the helper; none is copied. Server-originated
work is rate-limited at the source (D8). Reviewers reject any new heartbeat or topology timer that
lacks jitter. ADR-0074 D11's two-phase jittered drain follows the same rule.

### D10. What is removed (no backward compatibility)

The owner ruled 2026-10-26: no live customers; aggressive changes for the better.

- **Proto:**
  - `HeartbeatRequest` fields 3 and 4 stay but are marked `[deprecated = true]`, with a comment
    naming ADR-0073, in `proto/yuzu/agent/v1/agent.proto` and both gateway copies
    (`gateway/priv/proto/agent.proto`, `gateway/priv/proto/yuzu/agent/v1/agent.proto`). The agent
    stops populating them and the server and gateway ignore them (D15: no proto subtraction);
  - `agent_pb.erl`, `gateway_pb.erl` and `management_pb.erl` (`gateway/apps/yuzu_gw/src/`) are
    regenerated;
  - no dual parsing and no agent fallback.
- **Agent:**
  - the flat tag build becomes a state map plus an interval map, diffed against the base;
  - the topology attach block (`agent.cpp`, about l.3119-3137) and `last_attached_seq` go;
  - `yuzu.uptime_s` goes.
- **Server:**
  - `AgentHealthStore::upsert(Map)` becomes `apply(agent_id, StatusTags) -> ApplyOutcome`, with
    separate interval and state maps;
  - the field-4 branch of `HeartbeatIngestion::ingest` (`heartbeat_ingestion.cpp`, about l.176-200)
    goes;
  - the **legacy dispatch fetcher** (`server.cpp`, the `echo.fleet_snapshot` fan-out at about
    l.5542-5720) goes, with the store's `Fetcher` seam and
    `yuzu_viz_topology_fetch_duration_seconds`. Cold start becomes roster placeholders filled by
    resync, not a fleet-wide pull down the Subscribe streams;
  - the `echo.fleet_snapshot` row in `core_dispatch_capabilities.hpp` stays `system_reserved`
    with no server caller. It must not move to an operator-dispatchable catalogue fragment. The
    header's file comment (its "dispatches the SERVER issues to itself" lead and the row's bullet,
    which calls it the periodic fleet-wide snapshot pull) and the docstring of
    `tests/test_capability_catalogue_complete.py` are rewritten to say so: the row is kept only to
    keep the pair off operator surfaces, and the agent's pump runs the action through its local
    dispatcher.
- **Gateway heartbeat buffer** (`yuzu_gw_heartbeat_buffer.erl`): these go:
  - newest-snapshot coalescing (header l.13-24, `coalesce/2` at about l.588), snapshot-first
    eviction and send-without-snapshot;
  - per-tag counting, size checks and UTF-8 repair (about l.483-583; moved to the server, D3);
  - the `snapshot_oversize` and `snapshot_evicted` drop reasons (`drop_reason()` at l.169-170).
    `heartbeat_invalid` stays, for the unkeyable-session and encoder-raise drops (D4).

  Keep-newest coalescing, chunking, the byte cap and the session cap stay, applied to opaque
  heartbeats.

An old agent still populates fields 3 and 4. The new gateway and server decode them as the
deprecated fields they remain and ignore them. They still cost bytes until the agent is upgraded,
which is why this is one coordinated release.

### D11. The pump and ADR-0021

Converting the pump to an embedded-content Reflex is **out of scope**. The Reflex deployment runtime
is not live (`prefer_spark_` is false in production), and coupling a transport-cost fix to it would
stall the fix.

This ADR delivers the tunable and disableable parts now (`--topology-interval`, `--no-topology`,
`DISABLED`). It structures the pump as schedule, then action, then digest compare, then report, which
is the Spark-to-Reaction shape. The later conversion replaces only the schedule.

### D12. Server-pull when `/viz` is viewed: deferred

On-change push keeps a changed host's body within about 82 s at the default 60 s interval (72 s pump
plus 10 s send delay; one jittered interval plus 10 s in general), and an
unchanged host's body is current by definition. Pull-on-view would add little.

It would also make a `Response:Read` page view dispatch work to agents, a read causing execution that
the dispatch-authorization model would have to admit and audit. A future single-host "refresh now"
would be an explicit operator action with its own gate and audit verb. It would issue
`__resync__.topology` for one agent, not run as a side effect of a read. Fleet-view pull is rejected
outright for the same burst reason the dispatch fetcher is removed.

### D13. Observability

Labels are bounded enums, and every label value set below is closed. Each set is **one `constexpr`
array** in the code that both pre-seeds the family at boot (every combination at 0, per
`docs/observability-conventions.md`) and is the only set of values the code may emit, so a new
value is a change to that array, its test and this list. `via` is always `direct|gateway`, plus
`register` where noted. Changes follow `docs/observability-conventions.md`.

**Histogram buckets.** Latency histograms use the convention's default buckets. The byte- and
count-valued histograms here are not latencies, so they declare their own:
- `yuzu_agent_heartbeat_bytes` and `yuzu_agent_heartbeat_would_be_delta_bytes`: 256, 512, 1 Ki,
  2 Ki, 4 Ki, 8 Ki, 16 Ki, 64 Ki, 256 Ki and 1 Mi bytes. A quiet delta heartbeat sits in the first
  buckets; today's full map is about 4 KB; the 256 KiB tag cap is the last real bound;
- `yuzu_agent_heartbeat_tag_upserts`: 0, 1, 2, 5, 10, 20, 50, 100, 200 and 512 keys, so a quiet
  beat (0), a single change, and a full set (about 97 keys, at most 512) fall in separate buckets;
- `yuzu_agent_topology_report_bytes`: 16 Ki, 64 Ki, 128 Ki, 256 Ki, 512 Ki, 1 Mi and 2 Mi bytes,
  spanning the measured 50-800 KB bodies up to the 2 MiB cap.

**Agent:**
- `yuzu_agent_heartbeat_bytes` (histogram, the encoded heartbeat);
- `yuzu_agent_heartbeat_would_be_delta_bytes` (histogram; slice 2 only, see *Implementation
  slices*: the size the heartbeat would have as a delta, computed locally before the wire changes;
  removed in slice 5 when the delta is real);
- `yuzu_agent_heartbeat_tag_upserts` (histogram per beat);
- `yuzu_agent_status_tags_dropped_total{reason}`, with
  `key_oversize|value_oversize|invalid_utf8|count_cap|total_cap` (D1);
- `yuzu_agent_heartbeat_full_tags_total{reason}`, with `register|resync`;
- `yuzu_agent_commands_executed_total{plugin="__resync__"}` (the existing family);
- `yuzu_agent_topology_pump_total{outcome}`, with `ok|unchanged|truncated|failed` (`ok` and
  `unchanged` are both `OK` on the wire, D5);
- `yuzu_agent_topology_reports_total{reason,result}`, with `reason` `changed|refresh|startup|resync`
  and `result` `accepted|rejected|transport_error|unimplemented` (`rejected`: a `TopologyAck` with
  `accepted = false`, whose reason the server counts; `transport_error`: any other failed RPC,
  deadline included);
- `yuzu_agent_topology_report_bytes` (histogram).

**Server:**
- `yuzu_server_heartbeat_tags_total{via,outcome}`, with `via` `direct|gateway|register` and
  `outcome` `synced|full|diverged|no_base|rejected|absent|unverifiable`, plus
  `bad_signature|unsigned|replayed|unverified_session` from ADR-0074 wave 2 (D3, D16);
- `yuzu_server_tag_resync_total{outcome}`, with `sent|deferred|send_failed`;
- gauge `yuzu_server_resync_pending{action}`, with `tags|topology`: the size of the pending set
  (D8);
- gauge `yuzu_server_agents_tags_absent`: the agents with a live session on this replica whose
  latest heartbeat was `absent` (an agent older than this release, D3 step 1), recomputed on the
  fleet-gauge timer. It is server-owned and published at 0, like the journal meta-signals in
  `docs/observability-conventions.md`, so 0 means the rollout is complete on this replica. It is
  the only fleet-wide count of agents older than this release: `yuzu_fleet_agents_by_version` is
  built from status tags and omits them. From slice 11 (ADR-0074 wave 2) an agent older than
  slice 11 is counted `unsigned`, not `absent` (D16), so the rollout check is this gauge and
  `yuzu_server_agents_state_unsigned` both at 0;
- `yuzu_server_reattach_admission_refused_total{reason}` (slice 11), a counter with the closed
  `reason` set `revocation_degraded`: reattaches paced server-wide at admission
  (D14), registered at 0;
- `yuzu_server_gateway_refused_total{reason}` (slice 11), a counter with the closed `reason` set
  `pre_wave2`, unlabelled by gateway (the peer is in the WARN line and the audit row);
- `yuzu_server_audit_state_rows_total{verb,result}` (slice 11), a counter with `verb`
  `agent.state.bad_signature|gateway.upstream.refused|agent.reattach.challenge` and `result`
  `written|deferred|dropped`;
- every outcome and reason series that a slice-11 alert reads (the `bad_signature`, `unsigned`,
  `replayed` and `unverified_session` values on the three state counters, every
  `yuzu_server_reattach_challenge_total` outcome, `gateway_refused_total{reason="pre_wave2"}`
  and `audit_state_rows_total{result="dropped"}`) is registered at 0 at start, so `increase()`
  sees the first event; the promtool firing cases therefore seed each series at 0 and then step
  it to 1, and one case with the series absent asserts the alert stays quiet (the reason the
  registration is required);
- gauge `yuzu_server_agents_state_unsigned` (slice 11, from ADR-0074 wave 2): the sessions on this
  replica whose latest state payload was `unsigned` (D16: an agent older than slice 11), on the
  same timer and published at 0;
- `yuzu_server_agent_reattach_total{outcome}`, with
  `accepted|no_record|not_enrolled|superseded|malformed_session|degraded|rate_limited` (D14);
- gauge `yuzu_server_agents_tags_unserved{reason}`, with `no_base|diverged|withheld|unverifiable`:
  the agents with a live session on this replica whose state map is not being served as current
  (D3: no base, diverged awaiting a full set, withheld after three rejections, or an unverifiable
  digest prefix), on the fleet-gauge timer and published at 0. It is the count behind "state-derived
  gauges are absent" (*Fleet-gauge semantics*), so an operator can tell missing posture from a
  healthy fleet;
- `yuzu_server_agent_registration_store_failed_total{op}`, with `write|read` (the registration
  transaction, and the reattach read; D14);
- `yuzu_viz_topology_pushed_total{via,reason}` (gains `reason`: `changed|refresh|startup|resync`);
- `yuzu_viz_topology_push_parse_errors_total{via}` (unchanged);
- `yuzu_viz_topology_report_rejected_total{via,reason}`, with
  `parse|digest_mismatch|ip_conflict|oversize|unknown_session`, plus
  `bad_signature|unsigned|replayed|unverified_session` from ADR-0074 wave 2 (D7, D16; `parse` also moves
  the parse counter above);
- `yuzu_server_reattach_challenge_total{outcome}`, with
  `verified|bad_signature|cert_invalid|expired|degraded|send_failed|superseded|unsupported|capacity`; the
  counter
  `yuzu_server_reattach_challenge_extra_answer_total` (answers after the first, dropped
  unverified); and the gauges `yuzu_server_reattach_challenge_pending` and
  `yuzu_server_reattach_challenge_oldest_pending_seconds` (0 when none is pending), from ADR-0074
  wave 2 (D14);
- `yuzu_viz_topology_reclaim_total{outcome}`, with `reclaimed|conflict` (D6);
- `yuzu_viz_topology_reclaim_audit_total{result}`, with `written|deferred|dropped` (D6: the queued
  `reclaim_conflict` audit row; a non-zero `dropped` is a lost evidence row);
- `yuzu_viz_topology_reclaim_audit_queued`, a gauge (D6: the re-claim audit rows still queued);
- `yuzu_viz_topology_digest_total{via,outcome}`, with `match|mismatch|no_slot|empty|disabled|absent`,
  plus `bad_signature|unsigned|replayed|unverified_session` from ADR-0074 wave 2 (D16;
  `empty`: an empty digest; `disabled`: `DISABLED`; `absent`: no field);
- `yuzu_viz_topology_resync_total{outcome}`, with `sent|deferred|send_failed`;
- gauge `yuzu_viz_topology_slots{state}`, with `fresh`, `disconnected`, `agent_silent`,
  `pump_stuck`, `body_pending`, `report_rejected`, `awaiting_report` and `not_reported`: `fresh`
  plus every `stale_reason` value except `offline` (D6), computed from the same enum when a snapshot
  is built. `offline` hosts are added at read time from the durable roster and are not store
  entries.

**Existing viz families after the fetcher goes (D10).** Every `yuzu_viz_*` family is accounted for:
- **Retired with the fetcher:** `yuzu_viz_topology_fetch_duration_seconds` and
  `yuzu_viz_agent_dispatch_timeout_total`. Only the dispatch fetcher emits them. They stop being
  described, and their rows and example alerts leave `docs/user-manual/metrics.md`,
  `docs/user-manual/rest-api.md` and `docs/fleet-viz-invariants.md`.
- **Kept, with a new meaning:** `yuzu_viz_cache_hit_total` and `yuzu_viz_cache_miss_total` (the
  60 s render cache stays; a miss now rebuilds from the stored slots), and the single-flight
  `yuzu_viz_refill_waiters_total`, `yuzu_viz_refill_wait_timeouts_total` and
  `yuzu_viz_refill_oversize_drops_total` (a refill is now that rebuild; a wait timeout means a slow
  rebuild, no longer a fetcher past its deadline). `yuzu_viz_topology_request_seconds` stays, but
  its documented "cache-miss p99 is bounded by the 5 s fetcher deadline" becomes false: a miss is
  bounded by the rebuild, and the description changes with it.
- **Unchanged:** `yuzu_viz_topology_push_rejected_total` (the UP-1 spoof guard; it still moves on an
  `IP_CONFLICT`, which `yuzu_viz_topology_report_rejected_total{reason="ip_conflict"}` also counts),
  `yuzu_viz_pushed_cap_evictions_total`, `yuzu_viz_pushed_map_size`,
  `yuzu_viz_oversize_response_total`, `yuzu_viz_offline_hosts_total` and
  `yuzu_viz_local_edges_dropped_total`.

**Gateway:**
- `yuzu_gw_topology_proxied_total{result}`, with `forwarded|no_permit|oversize|upstream_error`;
- `yuzu_gw_heartbeat_coalesced_total` (unchanged; it counts keep-newest replacements, which now
  predict server-side `diverged` verdicts);
- **Peer guard, server side.** `kGatewayUpstreamRpcNames` (`server/core/src/gateway_peer_guard.hpp`)
  is the closed set of snake_case `rpc` labels. It gains `proxy_topology` and `proxy_reattach`, so
  it goes from five RPCs to seven, and the pre-seeded `yuzu_server_gateway_peer_denied_total{rpc,reason}`
  goes from 5 × 8 = 40 series to 7 × 8 = 56. The `static_assert` and the descriptor tripwire in
  `test_gateway_peer_guard.cpp` enforce it;
- `snapshot_oversize` and `snapshot_evicted` are retired from
  `yuzu_gw_heartbeat_buffer_dropped_total{reason}`, and their documentation is removed.
  `heartbeat_invalid` stays and now counts only unkeyable-session and encoder-raise drops; its
  documentation is updated to say so.

**Alerts** (`docs/prometheus/yuzu-alerts.yml`, all `severity: ticket`, never paging). Each rule gets
a `runbook_url` to a section of `docs/user-manual/metrics.md` written in slice 10, a responder
action in its annotation, and a case in `tests/prometheus/yuzu-alerts.test.yml` that shows it firing
on the sustained condition and staying quiet on the expected one.
- `YuzuHeartbeatTagDivergenceSustained`, evaluated **per `via`**:
  `sum by (via) (rate(yuzu_server_heartbeat_tags_total{via=~"direct|gateway",outcome="diverged"}[30m]))`
  divided by the same sum over every outcome except `absent`, `unverifiable` and the wave-2
  `bad_signature`, `unsigned`, `replayed` and `unverified_session` (D16; counted by their own rule
  below, so a registration's `unverified_session` window never dilutes the ratio, and `unsigned`
  is excluded for the reason `absent` is: it is old agents), above 0.01, for
  30 min, **and** that denominator above 1 heartbeat per second (a minimum-traffic guard, so a
  handful of agents cannot fire it).
  - For `via="gateway"` it also requires the fleet's coalescing to be low:
    `(sum(rate(yuzu_gw_heartbeat_coalesced_total[30m])) or vector(0))` divided by
    `sum(rate(yuzu_server_heartbeat_tags_total{via="gateway"}[30m]))` below 0.001, joined with
    `on()` over the two fleet-wide sums. The denominator is the server-side count of gateway-relayed
    heartbeats, which the rule already computes; the gateway exports no heartbeat-total counter
    (`yuzu_gw_telemetry.erl`). No per-agent or per-gateway join exists or is needed: the gateway
    series and the server series share no label. The `or vector(0)` makes an unscraped gateway, or
    a coalescing series with no samples yet, count as no coalescing, so the branch can still fire;
    without it the `on()` join with an empty side returns nothing and the branch is silent.
  - For `via="direct"` there is no coalescing, so no join.
  - Meaning: outside an outage, a sustained share indicates a canonical-form or agent delta defect,
    not a fleet event. Responder: find the agent versions involved (MCP `list_agents`), compare
    them with the `v1` golden vectors, and check for per-RPC balancing (*Server stores*: a
    `diverged` plus `no_base` share near 100 %).
  - Tests: fires at a 2 % share sustained for 30 min; quiet during a 20-minute post-restart
    `no_base` wave (not `diverged`); quiet below the traffic guard; quiet for `via="gateway"` while
    coalescing is high; fires for `via="gateway"` when the coalescing series is absent.
- `YuzuVizTopologyResyncBacklog`, either of:
  - the topology pending set never empties and deferrals continue:
    `min_over_time(yuzu_server_resync_pending{action="topology"}[30m]) > 0` and
    `increase(yuzu_viz_topology_resync_total{outcome="deferred"}[30m]) > 0`. The documented drain
    after a server restart is N / `--topology-resync-rate`: about 8 min for N = 100,000 at the
    default, well inside 30 min. A replica whose N / rate exceeds 30 min raises the window in the
    rule; the runbook says so;
  - `increase(yuzu_viz_topology_resync_total{outcome="send_failed"}[30m]) > 0` or the same on
    `yuzu_server_tag_resync_total`: a send attempted on an installed session failed, so divergence
    persists. The causes are a kill switch on `__resync__`, a failed gateway forward (its 15 s
    deadline or an upstream error), an agent the gateway reported `not_connected` or `agent_disconnected`, a gateway without the dispatch-tag capability, or a stream
    that ended between the session check and the send (D8). A single transient failure therefore
    raises the ticket. A per-OS kill switch on `__resync__` for the agent's OS is a cause too.
    The shared `send_to` check function returns its cause (`per_os_withheld`, `tag_invalid`,
    `gateway_capability_missing`, `no_stream`) rather than today's bare `false`, and the issuer
    logs it at WARN, so the runbook separates the causes by that log. A degraded
    enablement store shows as `deferred`, in the first branch.
  - Responder: check Postgres pool saturation (`YuzuPgPoolSaturated`, the issuer defers at its
    first failed record write), the `__resync__` kill switch, and the issuing rate against N.
  - Tests: quiet during an 8-minute post-restart drain; fires when the set stays non-empty for
    30 min; fires on one `send_failed`.
- `YuzuAgentsTagsAbsent`: `yuzu_server_agents_tags_absent` stays above 0 for 24 h. It bounds the
  window in which un-upgraded agents are invisible to the health and posture gauges (*Upgrade
  (breaking)*).
  Responder: list stragglers with MCP `list_agents` and upgrade them. Tests: quiet at 0; fires after
  24 h above 0.
- `YuzuVizTopologyReclaimAuditDropped` (ticket):
  `increase(yuzu_viz_topology_reclaim_audit_total{result="dropped"}[1h]) > 0`. Meaning: that many
  refused re-claims have no `topology.push.rejected` evidence row (D6). Responder: check the audit
  store and Postgres pool; the conflicts are still counted on `yuzu_viz_topology_reclaim_total`
  for the same window, and the evidence gap is recorded in the incident. Tests: quiet at 0; fires
  on one dropped row.
- `YuzuAgentRegistrationStoreWriteFailing` (ticket):
  `increase(yuzu_server_agent_registration_store_failed_total{op="write"}[1h]) > 0`. Meaning: that
  many agents have no current registration record, so the next server restart answers their
  reattach `NO_RECORD` and forces them to reconnect and register in full; write losses cluster in
  registration storms, so the next restart repeats the storm for them. Responder: check Postgres
  pool saturation and the store's logs; the agents recover on their next registration. Tests:
  quiet at 0; fires on one failed write.
- `YuzuHeartbeatTagsRejected` (ticket):
  `sum(increase(yuzu_server_heartbeat_tags_total{outcome="rejected"}[1h])) > 0` `and on()`
  `max(yuzu_server_agents_tags_unserved{reason="withheld"}) > 0`. Meaning: an agent's payload
  failed the caps, the class check or its own full-set digest three times running, which is an agent
  or canonical-form defect (D1, D3), never load; its posture is withheld. Responder: find the agent
  in the WARN log, compare its version with the `v1` golden vectors. Tests: quiet on one rejection
  followed by a synced heartbeat; fires once an agent is withheld.
- `YuzuAgentReattachDegraded` (ticket):
  `sum(increase(yuzu_server_agent_reattach_total{outcome="degraded"}[5m])) > 0` for 15 min.
  Meaning: the registration-store read is failing, so gateway agents are answered `DEGRADED`
  (retried every 5 s, fail-closed) and get no installed session, which holds their commands and
  containment pushes on this replica. Responder: check Postgres pool saturation and
  `yuzu_server_agent_registration_store_failed_total{op="read"}`. `no_record` is not alerted: it is
  the expected answer for an agent whose record was never written (first start on this release, or
  a write failure, which `YuzuAgentRegistrationStoreWriteFailing` already raises), and it recovers
  by re-registration. Tests: quiet on a 2-minute degraded burst; fires at 15 min.
- `YuzuStateSignatureRefused` (ticket; slice 11, from ADR-0074 wave 2):
  `increase(yuzu_server_heartbeat_tags_total{outcome="bad_signature"}[30m]) > 0` or the same on
  `yuzu_viz_topology_digest_total` and `yuzu_viz_topology_report_rejected_total{reason="bad_signature"}`,
  or `increase(yuzu_server_reattach_challenge_total{outcome="bad_signature"}[30m]) > 0`, or an
  `expired` share above 0.02 of challenges resolved over 1 h with at least 100 resolved (an
  endpoint that powers off or leaves mid-challenge is an honest `expired`, so a single one stays
  quiet; the honest baseline is measured in slice 11), or an `unverified_session` share above
  0.05 of state payloads for 1 h. `unsigned` is not counted (a rollout in progress), and neither is
  `replayed` (an honest reorder produces it; it is counted, not alerted). Meaning: a gateway altered
  agent content, challenges are failing, or long-lived sessions have passed their bound
  certificate's notAfter with no re-bind (D16), so their state has stopped flowing. Responder: the
  `agent.reattach.challenge` row for a `bad_signature` is never suppressed and names the agent and
  the gateway peer; an `agent.state.bad_signature` row is written for the first failure per
  session only, so the gateway for later ones comes from the session's route row or the
  gateway's own logs. Check that gateway first, then certificate renewal. `degraded` and
  `send_failed` are not in this rule: they report the server's revocation read or store, or the
  management plane, failing, not a gateway altering content; they have their own rule below.
  Tests (promtool): quiet through an expected post-restart challenge wave and on a single honest
  `expired`; quiet with `unsigned` stragglers; fires on one `bad_signature`, on an `expired`
  share above the threshold, and on a sustained `unverified_session` share.
- `YuzuReattachChallengeDegraded` (ticket; slice 11): the share of
  `yuzu_server_reattach_challenge_total{outcome=~"degraded|send_failed|capacity|cert_invalid|unsupported"}` above 0.2 of challenges
  resolved for 15 min, with at least 100 resolved, or
  `yuzu_server_reattach_challenge_oldest_pending_seconds` above 360 for 10 min (a sweep that is
  not resolving: the age of the oldest `challenge_pending` session, 0 when none is pending,
  against `--reattach-connected-wait` + expiry + one issuer pass at the defaults; the literal is
  re-tuned when either flag is changed, because a rule cannot read a flag).
  Meaning: reattached agents are not being verified because the revocation read or store is
  degraded, or the gateway management plane is failing forwards, or CONNECTED re-announces are
  late, or challenge concurrency is undersized (`capacity`), or agents' certificates are invalid
  (`cert_invalid`: renewal) or too old to answer (`unsupported`: upgrade them); their state is
  not flowing. Responder, by the dominant outcome: the revocation/CA read and
  `YuzuPgPoolSaturated`; the gateway management plane and its notify-queue depth;
  `--reattach-challenge-concurrency`; certificate
  renewal; the agent version. Tests: quiet through a post-restart wave; fires on a sustained
  share of each outcome, and on an oldest-pending age held past the bound with no resolutions.
- `YuzuGatewayRefusedPreWave2` (ticket; slice 11):
  `increase(yuzu_server_gateway_refused_total{reason="pre_wave2"}[1h]) > 0`. Meaning: a gateway
  older than wave 2 is still connecting, and its agents are unreachable. Responder: upgrade the
  gateway named in the WARN line and the `gateway.upstream.refused` row. Tests: fires on one
  refusal; the slice-11 upgrade window is declared by silencing it for the window.
- `YuzuStateAuditRowsDropped` (ticket; slice 11):
  `increase(yuzu_server_audit_state_rows_total{result="dropped"}[1h]) > 0`. Meaning: a
  tamper-detection or refusal audit row was lost. Responder: the audit store and
  `YuzuPgPoolSaturated`; the WARN lines carry the lost rows' facts. Tests: fires on one drop.

**Diagnosis.** The series above separate the three usual causes of divergence:

| Symptom | Likely cause | Next check |
|---|---|---|
| `diverged` rises on `via="gateway"` only, with `yuzu_gw_heartbeat_coalesced_total` | gateway coalescing: an upstream outage, or `heartbeat_batch_interval_ms` near the heartbeat interval (D4) | upstream breaker state; the flush interval. Self-heals by resync |
| `diverged` on both `via` values, coalescing near zero | an agent delta or canonical-form defect | agent versions (MCP `list_agents`); the golden vectors |
| `rejected` rises | an agent encoding or cap defect (D3, step 2) | `yuzu_agent_status_tags_dropped_total` on the agents |
| `unverifiable` rises | agents with a digest version the server does not implement (D3) | server and agent versions |
| `diverged` plus `no_base` near 100 % | per-RPC balancing in front of the server (*Server stores*) | the load balancer |
| `yuzu_server_resync_pending` high and `deferred` rising, `send_failed` at 0 | server overload: the issuer is deferring on Postgres (a record write or the enablement read failing) or on the rate | `YuzuPgPoolSaturated`, `--tag-resync-rate`, `--topology-resync-rate` |
| `yuzu_viz_topology_reclaim_audit_queued` high and not falling | re-claim conflicts arriving faster than the bounded per-pass audit drain writes them (D6); the issuer still runs a pass after each 1 s of writing | Postgres write latency, then the gateway's IP churn |
| `send_failed` rising | the `__resync__` kill switch (whole-action or per-OS), failed gateway forwards, agents a gateway reported `not_connected` or `agent_disconnected`, or a gateway without the dispatch-tag capability; the issuer's WARN log names the cause; after a kill switch is cleared, withheld agents converge within up to 15 min (the per-OS backoff cap) | plugin configuration, then the gateway management plane |

**Freshness SLIs.** Two ratios measure what this ADR changes, per replica:
- tag sync: the share of heartbeats counted `synced` or `full` among all but `absent` and
  `unverifiable` (and, from ADR-0074 wave 2, `unsigned`, `bad_signature`, `replayed` and
  `unverified_session`, so slice-10 and slice-11 measurements compare), from
  `yuzu_server_heartbeat_tags_total`;
- topology freshness: `yuzu_viz_topology_slots{state="fresh"}` over the sum of every state except
  `not_reported`.

Slice 10 records their measured values on the rig. No objective is set here (open point 15).

**Fleet-gauge semantics.** `yuzu_fleet_*` are rebuilt from the merged views. While an agent is
`no_base` (after a server restart, until its full set lands; from ADR-0074 wave 2 also after every
registration, a gateway restart or reconnect included, until the challenge round trip, the resync
issuance and the next heartbeat have passed, D16), its state-derived gauges are absent,
not zero, and its interval-derived gauges are present. The documented consequence after a server
restart, for N = 100,000 agents on one replica, at the configured rates (upper-rate figures: D8
gives the issuer's real throughput bounds, under which tag issuing may take 100-400 s, or about
500 s behind a single gateway cluster; slice 10 measures it) (D8, D14):
- an agent's tags converge about two minutes after **its** reattach (up to 36 s to the first
  heartbeat, issuing at N / `--tag-resync-rate`, about 50 s, then up to 36 s to the full set);
- the reattach wave itself takes about 50 s (ten or more gateways, at the server's 2000/s cap) to
  about 3.5 min (one gateway), so the last agent's state-derived gauges are back about 3 to 6 min
  after the restart, instead of one heartbeat;
- topology follows at N / `--topology-resync-rate`, about 8 min after the reattach wave.

### D14. Registration replay by ids: the gateway keeps no RegisterRequest

**Why.** This is the no-per-agent-state ruling applied to the largest piece of per-agent state the
gateway holds. The gateway is a relay. A registration's facts belong to the server, which already
decides enrollment, owns the route directory (ADR-2002 WS-4) and holds the durable endpoint store.
Keeping the request so the gateway can replay it later makes the gateway a second, weaker copy of
server state. That copy is about 87 KB per agent, and it holds a credential.

**What the gateway keeps per agent.** Each item is part of the connection and is justified by a
reader, not by habit:

| Fact | Why the gateway needs it |
|---|---|
| `agent_id` | the routing key for command fan-out and the registry; sent on reattach |
| `session_id` | heartbeat admission and binding (`yuzu_gw_heartbeat_admission`); sent on reattach for the route-directory CAS |
| connection, stream and owner references | delivering commands down the agent's own Subscribe stream |
| `stream_home_id` | already sent in the CONNECTED notification that follows a reattach (`yuzu_gw_upstream.erl`, `handle_cast({notify_stream_status, ...})` at about l.1442-1478), with `cluster_id` and the wire capabilities, unchanged |
| owner key | the key of the session's `yuzu_gw_owner_sessions` row, so an owner restart finds its ids (`yuzu_gw_agent_sup`); process-local, never sent upstream |
| observed peer address | a transport fact only the gateway sees. It fills `RegisterRequest.gateway_observed_peer` today and is sent on reattach so the server's session keeps it. The gateway keeps the raw origin it decided (`origin_text/1` in `yuzu_gw_agent_service.erl`), empty when it has no observation. Today's `peer_addr` substitutes `<<"unknown">>` for empty; that display value is never what reattach sends. |
| `connected_at` | today read only by the management reads this ADR retires (`yuzu_gw_mgmt_service.erl`), and carried across an owner restart (`yuzu_gw_agent` recovery). With slice 0b it has no reader, and 0b removes it with its last reader |

It keeps **no** hostname, platform, version, plugin list, plugin names, scopable tags, status tags,
enrollment token, CSR, certificate or attestation.

**The pending row.** Between Register and Subscribe, `yuzu_gw_agent_service:register_upstream/4`
stores a `yuzu_gw_pending` row (`yuzu_gw_registry:store_pending/3`) that today holds the verbatim
`register_req` and its `agent_info`: a fourth copy, with the token, for the pending TTL. Under this
ADR that row keeps only `agent_id`, the observed origin, `conn_key` and `registered_at`, the
connection facts the Subscribe match and the per-connection session cap need.

**Replay becomes reattach.**

```proto
// GatewayUpstream
rpc ProxyReattach(ReattachRequest) returns (ReattachResponse);
message ReattachRequest {
  string agent_id = 1;
  string session_id = 2;          // authoritative; x-yuzu-session-id must equal it or MALFORMED_SESSION
  string observed_peer = 3;
}
message ReattachResponse {
  bool accepted = 1;
  string session_id = 2;          // the adopted session
  ReattachRefusal refusal = 3;    // NO_RECORD | NOT_ENROLLED | SUPERSEDED | MALFORMED_SESSION | DEGRADED | RATE_LIMITED
  uint32 retry_after_ms = 4;      // set with RATE_LIMITED (>= 1000) and DEGRADED (5000); never 0
}
```

- **Triggers and pacing are unchanged.** `yuzu_gw_upstream`'s replay (described in its module
  header, "Registration replay: what the server says it does not know") keeps everything it has
  today:
  - targeted replay of `unknown_session_ids`;
  - full replay only on evidence the server lost state;
  - start jitter (`registration_replay_start_jitter_ms`);
  - the replay permit pool and concurrency cap (`upstream_replay_concurrency`);
  - the 60 s full-replay cooldown (`FULL_REPLAY_COOLDOWN_MS`);
  - the per-session replay guard (`registration_replay_session_guard_ms`, default 10 s), which
    drops a verdict naming a session replayed inside the window;
  - re-announcing CONNECTED after an adopt (`yuzu_gw_agent:reannounce/2`).

  The payload changes, from a stored request to two ids and a peer address, and one mechanism is
  added: a per-session timer for `RATE_LIMITED` and `DEGRADED`, which requeues the session after a
  full-jittered share of `retry_after_ms` and clears that session's `recent_replays` stamp, so the
  10 s guard does not swallow the retry. No delayed requeue exists in `yuzu_gw_upstream` today. That removes the
  `local_error` encode-failure branch of `replay_send/4`.
- **The observed peer on the server.** `observed_peer` is parsed with the same strict
  `normalize_bare_ip` that ProxyRegister applies to `gateway_observed_peer`. Empty, or a value
  that does not parse, means "not observed": the session's source IP and any reattach audit row
  fall back to the gateway's own IP and record `origin_observed=false`, exactly as ProxyRegister's
  audit attribution does today (`gateway_service_impl.cpp`).
- **Which session id counts.** The body's `session_id` is the session presented. The gateway also
  sends it as `x-yuzu-session-id`, as replay does today. The server refuses `MALFORMED_SESSION`
  when the metadata value is present and differs from the body, or when the body's id is not a
  server-minted session id (`is_server_minted_session_id`, the check ProxyRegister applies).
- **Server** (`GatewayUpstreamServiceImpl::ProxyReattach`, `server/core/src/gateway_service_impl.cpp`):
  0. gateway peer authorization (`GatewayPeerGuardedService` override; D7's rule for a new upstream
     RPC). The guard is the outer override, so it runs, and counts every denial and writes its
     own denial audit row where its contract writes one (`gateway_peer_guard.hpp`: not for
     `null_context`, `not_authenticated` or `no_cert`, and within the denial audit budget),
     before the handler is entered;
  1. `onbehalf::enforce(context)`, as the handler's first statement and before any side effect, as
     in every gateway-upstream handler; then the `--reattach-rate` token bucket. An over-rate call
     answers `RATE_LIMITED` here, before `registration_lock_for` and before any Postgres read, so
     the bucket protects the pool it exists for. `retry_after_ms` is backlog-aware, with a floor:
     max(1,000, 1,000 × refusals in the last second / `--reattach-rate`) milliseconds (10,000
     refusals at 2,000/s gives 5,000 ms; a unit test pins that case). The time to
     the next token (about 0.5 ms at 2000/s) is not used, because it would send every over-rate
     gateway back in a tight, aligned loop that loads the same gRPC handlers `BatchHeartbeat`
     needs. The gateway waits a full-jittered delay in [0, `retry_after_ms`] before it requeues the
     session (D9). A `DEGRADED` answer carries a fixed 5,000 ms, so a degraded pool is not retried
     in a tight loop either, and the gateway treats a 0 from any server as the 1,000 ms floor. The
     bucket is one per replica, shared by every gateway, with no per-gateway
     share: during a storm one gateway's replay can hold another gateway's agents in
     `RATE_LIMITED`, with their streams up but no session installed, so no command, containment
     included, routes to them until a later attempt is admitted. The delay is bounded by the
     storm's length at `--reattach-rate`; whether to key the bucket per gateway peer is open
     point 18;
  2. `registration_lock_for(agent_id)`;
  3. enrollment status read (the existing fast-path read, `get_pending_status`). Only
     `PendingStatus::approved` proceeds. `pending`, `denied` or no row answers `NOT_ENROLLED`. A
     store error answers `DEGRADED` (the fast path's `UNAVAILABLE` semantics), never
     `NOT_ENROLLED`. Reattach can never enrol. "Revoked" is not an enrollment state: certificate
     revocation is serial-scoped, and it does not gate reattach, just as it does not gate the
     ProxyRegister fast path today;
  4. read the agent's `AgentRegistrationStore` record and its interned plugin set. A missing
     record, or one whose stored `session_id` is not the presented session id, answers
     `NO_RECORD`; a degraded read answers `DEGRADED`, retryable and fail-closed. The read comes
     before the adopt step, so a refusal here leaves the route directory untouched. **Never
     install a session from partial facts:** an empty plugin list would make dispatch report
     `plugin_not_found`, and empty scopable tags would silently change scope results;
  5. **the same adopt decision ProxyRegister uses** (`renew_leases` / `reclaim_tombstoned_session`
     CAS, `server/core/src/gateway_route_store.hpp` and its FORWARD NOTE), extracted into one shared
     function and called from both RPCs. Never a second copy. The #4669 cluster-affinity guard is
     not part of this decision: it is checked on the CONNECTED re-announce
     (`GatewayRouteStore::announce_connected`), which follows a reattach exactly as it follows a
     register, so it applies to both paths unchanged. ADR-0074 Conflict 1 decided on 2026-10-29 that
     affinity is dropped; whether the guard goes before its wave 2 or with wave 4 is an ADR-0074
     sign-off item, and either way it changes that one site;
  6. install the `AgentSession` through `AgentRegistry::register_agent`, from an `AgentInfo`
     rebuilt from the record, then map the adopted session id and `observed_peer` as
     ProxyRegister's adopt path does. Because the install
     runs the same code as a Register:
     - `plugin_names`, `plugin_meta` and `legacy_echo_wire_name` are derived from the stored
       PluginInfo list exactly as at registration, including the pre-rename `tar` to `echo`
       normalisation (`agent_registry.cpp`);
     - the stored scopable tags go through the same ingest validation, including dropping a
       self-reported `service` key (#3295), and are treated as a fresh Register treats them.
       `TagStore` stays the authority wherever it has a row for the agent; the record's copy is only
       the in-memory fallback a gateway-proxied session already has. Reattach never writes to
       `TagStore`, so it never re-creates a tag an operator removed there.

  The CONNECTED re-announce then sets `gateway_node`, wire capabilities, `stream_home_id` and
  `cluster_id`, as today. Status tags and topology are **not** in the record. A replica that still
  holds the agent's `AgentHealthStore` entry (an upstream reconnect to the same replica within 90 s)
  continues from that base. On a replica with none (a server restart, another replica, an entry
  pruned after 90 s without a heartbeat) the next heartbeat is `no_base`, and `__resync__.tags`,
  then `__resync__.topology`, converge them (D3, D8).
- **Reattach is a continuation, not a registration.** A successful reattach fires no
  `agent.registered` webhook or offload event and writes no registration audit row, because the
  agent did not enrol or register again. The install it shares with Register (step 6) still
  publishes `agent-online`, which is correct (the session is newly live on this replica), and
  would increment `yuzu_agents_registered_total`: reattach skips that increment, so the counter
  keeps meaning registrations, and the adopt is counted on the reattach family instead. Every
  outcome is counted on
  `yuzu_server_agent_reattach_total{outcome}` (D13). The refusals that say something about the
  caller, `NOT_ENROLLED` and `MALFORMED_SESSION`, also write an `agent.reattach` audit row with
  `result=refused` and the refusal: principal the authorized gateway peer, `gateway-peer:<spki8>`
  in the peer guard's naming (`gateway_peer_guard.cpp`). The guard passes nothing to the inner
  handler, so the handler derives the leaf SPKI from the same `grpc_peer_evidence.hpp` evidence
  through one shared helper, never a second derivation; under `--insecure-gateway-peer` no SPKI
  decision exists and the principal is `gateway-peer:unverified`. The other gateway-upstream rows
  use `gateway_cluster:<cluster_id>` (a caller-asserted value), so the row also carries the
  `cluster_id` in its detail for correlation; the principal stays the authenticated peer because
  that is what admitted the call. `principal_role` is `gateway` as the other gateway-upstream
  audit rows set it (`gateway_service_impl.cpp`), target the `agent_id`, and every
  caller-supplied field (`agent_id`, the presented session id) through `audit_token` (CWE-117). `SUPERSEDED`, `NO_RECORD`, `DEGRADED`
  and `RATE_LIMITED` are counted only, as ProxyRegister's replay refusals are today: runs of
  `SUPERSEDED` are expected after every reconnect storm, so auditing them would flood the audit log
  and add Postgres writes in the window D8 calls unmeasured.
- **Every outcome, in one table.** The adopt decision is shared (step 5), so ProxyRegister and
  ProxyReattach answer from the same outcome. ProxyReattach always answers `OK` with a
  `ReattachResponse`; its refusals are values, never gRPC error statuses, so the gateway's breaker
  (`yuzu_gw_upstream:record_result/2`) sees an answer it can classify.

  | Outcome | ProxyRegister answers (today) | ProxyReattach refusal | Gateway action | Breaker |
  |---|---|---|---|---|
  | adopted | `OK`, adopted session | none (`accepted = true`) | re-announce CONNECTED (`yuzu_gw_agent:reannounce/2`) | success |
  | no record, or a record from another session (step 4) | not applicable | `NO_RECORD` | disconnect the agent's stream | success |
  | not `approved` (step 3) | rejected enrollment (`accepted = false`) | `NOT_ENROLLED` | disconnect the agent's stream | success |
  | superseded by a different live session, or held by another agent | `FAILED_PRECONDITION` | `SUPERSEDED` | disconnect the agent's stream | success |
  | presented id malformed, or body and metadata differ | `FAILED_PRECONDITION` | `MALFORMED_SESSION` | disconnect the agent's stream | neutral |
  | enrollment, record or directory read degraded | `UNAVAILABLE` | `DEGRADED` | **keep the stream**; requeue the session after `retry_after_ms` (the per-session timer) | neutral |
  | over `--reattach-rate` | not applicable | `RATE_LIMITED` | keep the stream; requeue the session after `retry_after_ms` | neutral |
  | install refused at step 6: `DeviceTokenStore::revoke_by_device` failed for a prior session on this replica (#3401, fail-closed) | `UNAVAILABLE` | `DEGRADED` | keep the stream; as for `DEGRADED` above | neutral |
  | install refused at step 6: a concurrent registration superseded it | `UNAVAILABLE` | `SUPERSEDED` | disconnect the agent's stream | success |

  `AgentRegistry::register_agent` has these two refusals of its own (`agent_registry.cpp`, about
  l.178-188 and l.222-231). Both come after step 5's adopt CAS has already renewed or reclaimed the
  route row; that row is left to the winning or the next session, as on ProxyRegister today, which
  answers both with gRPC `UNAVAILABLE`. ProxyReattach maps them to values instead, so neither feeds
  the breaker as a failure.

  `DEGRADED` must never disconnect: a Postgres outage would otherwise tear down every agent the
  gateway holds. `SUPERSEDED` stays a breaker success, as `FAILED_PRECONDITION` is on replay today,
  so a run of stale replays after a reconnect storm cannot trip the breaker.
- **Fallback is re-registration by the agent, not `__resync__`.** On `NO_RECORD` or `NOT_ENROLLED`,
  the gateway does what it already does for a replay answered `accepted = false`
  (`yuzu_gw_upstream:replay_send/4`, about l.1964-1976): it disconnects the agent's stream. The agent
  reconnects with its jittered backoff (D9) and sends a fresh Register, which runs the full
  enrollment path and writes a new record.

  `__resync__` cannot serve here. It is a Subscribe command, so the server must already hold an
  installed session to route it, and installing a session without the registration facts is exactly
  what step 4 refuses.
- **Authority is unchanged, and stated so it stays that way.** Today's replay presents the stored
  request, but for an enrolled agent the server takes the fast path and ignores the token. Replay
  authority already rests on two things:
  - the gateway's peer authorization;
  - the agent's durable enrolled status.

  The route-directory CAS is a supersession fence, not proof that the gateway holds the session: it
  refuses a session superseded by a different live one, but a tombstoned or absent row is reclaimed
  under any well-formed session id. Reattach rests on the same two things as the ProxyRegister fast
  path, so removing the token removes exposure, not a check.
- **Reattach and ADR-0074 D5's per-session signature: the challenge after reattach (decided by the
  owner, 2026-10-30; lands in ADR-0074 wave 2).** Reattach itself carries ids only and has no
  agent step, so it cannot carry the D5 per-session proof. The requirement is:
  - after a reattach, the server sends a signed session-start challenge, the same challenge D5
    issues at the start of every session, single-use, with a fresh nonce and an expiry
    (`--reattach-challenge-timeout`, default 30 s, unmeasured; slice 11 measures it on the S1 rig);
  - **carrier.** The challenge is a system-reserved command, `__session__.challenge`, built with
    `build_classified_command(DispatchCaller{.system = true}, ...)` like every system push: a
    `system_reserved` catalogue pair with `ExecuteGate::None`, a third `SystemReservedPush`
    enumerator (`session_challenge`; `kSystemReservedPushes` grows to 7, with its SCOPE OF THE
    BYPASS entry), refused to every operator surface by `classify_and_authorize_dispatch`. Its id
    is minted fresh per challenge, so the agent's dedup claim (the safe default; `__guard__`
    stays the only bypass) is harmless. It is exempt from every enablement gate (*decided by the owner on 2026-11-01*): no whole-action or
    per-OS kill switch, and no unreadable switch, may hold it back, because every gateway session whose
    challenge has not verified stays unroutable, and that would hold back protective delivery (the
    quarantine control actions and `__guard__.push_rules`) in breach of the protective-set rule
    (quarantine routed concern, clause 3). The exemption is made by adding `__session__.challenge`
    to the one protective-set predicate in `protective_actions.hpp` (`is_protective_action`), and
    `__session__` to its companion `plugin_owns_protective_actions` in the same header (so a
    plugin-level switch row on `__session__` is never audited as an effective stop), with the
    exhaustive table in `tests/unit/test_protective_actions.cpp` extended; never by a second list.
    That widening is the security decision this paragraph records. It changes what can hold the
    push back, never who can send it: the predicate is read only on enablement paths, after
    `classify_and_authorize_dispatch`, which still refuses the carrier to every operator surface.
    Because the same predicate drives every enablement gate, the challenge is also exempt from the
    send-time per-OS withhold and its presence read (`kill_switch_denial` returns no withheld OS
    for a protective pair, and the issuer's shared `send_to` check takes the withheld-OS set from
    it, never re-deriving one) and from the plugin-presence filter (`ids_missing_plugin` exempts
    protective pairs). It is NOT what carries the challenge past the #881 containment gate, which
    keys on `is_quarantine_control_plugin` alone: the challenge reaches a contained gateway agent
    because it is a `SystemReservedPush` sent through `send_system_reserved` (*Security*), and a
    quarantined gateway agent must still verify before its containment can be re-applied. Slice 11
    amends every text that enumerates the set: the `protective_actions.hpp` header and predicate
    docs, the quarantine routed concern's clause 3, the `kill_switch_denial` comment in
    `agent_registry.hpp`, `plugin_config_parsers.hpp`, `enablement_units.hpp`, the reconciler
    comment in `server.cpp` (which also wrongly credits the predicate with the #881 bypass),
    `mcp_server.cpp`, ADR 3005 and the `docs/mcp-server.md` cascade bullet. An operator who
    wants challenges to stop stops the gateway. A slice-11 test sets a whole-action switch, a per-OS
    switch and an unreadable switch on `__session__.challenge` during a reattach wave and asserts that
    every challenge is still issued and verified, on a gateway agent and a direct agent; another
    asserts every operator surface (MCP `execute_instruction`, `/api/command`, the legacy
    forwarder, the dashboard) still refuses `__session__.challenge` after the widening. `notify_exec_tracker` skips its prefix, and its reply is
    dropped at both ingest paths before the provenance lookup, keyed on the response's plugin
    field as the `__resync__` reply is, and handed to the challenge verifier instead. A
    direct-connected agent gets it on its Subscribe stream. For a gateway agent there is no
    server-held stream: it goes as a `SendCommand` on the management plane, which needs the
    session's `gateway_node` and `cluster_id`, and those are set only by the CONNECTED
    re-announce. The gateway holds that re-announce in its bounded notify store (#4632), drained
    at most 10 in flight, held while its upstream breaker is open and resent with a jittered
    backoff of 1 s to 60 s when unacknowledged, so under a reattach storm it can arrive minutes
    late. It is lost by eviction or a full store (which arms a registration replay), by a local
    encode failure or a request-class refusal from the server (no replay), or superseded by a
    later DISCONNECTED for the same agent; in every case the CONNECTED-wait deadline below
    resolves the session `send_failed` with the record kept. So every
    `challenge_pending` session has two deadlines, both swept by the issuer's pass: a
    CONNECTED-wait deadline, which starts at install (`--reattach-connected-wait`, default 300 s,
    unmeasured, set well above the notify drain time at `--reattach-rate`; slice 11 measures it),
    and the answer deadline, the expiry, which starts at the send. The challenge is sent once
    CONNECTED has set `gateway_node` and `cluster_id`. A session past its CONNECTED-wait deadline
    resolves `send_failed`, never `expired` (nothing was learned about the agent), and is handled
    as a failed forward (below: uninstalled, the record kept); `expired` is reserved for a
    challenge that was sent and not answered. A slice-11 test throttles a gateway's notify drain
    so CONNECTED arrives after the expiry and asserts `expired` 0, the record kept and the
    session verified once the challenge is sent;
  - **forwarding.** A gateway challenge never uses `gw_pending_` or `forward_gateway_pending`
    (one detached thread per command, 300 s, three retries, #3279), for the reason D8 gives for
    resyncs. It goes through the issuer-owned forwarder (D8: the in-flight table, `TryCancel` at
    stop, joined before `gw_mgmt_pool_`) as one forward per agent, because each challenge is
    signed for one agent, with `timeout_seconds` equal to the challenge expiry, a client deadline
    a few seconds above it, and no retries. It shares the forwarder's ownership rules, not its
    threads: at most `--reattach-challenge-concurrency` challenge forwards are in flight per
    replica, driven by the gRPC async client rather than a thread per forward. The issuer owns
    one `CompletionQueue`, polled by a dedicated issuer-owned thread (never the issuer's pass
    thread, so a pass blocked in a Postgres lease cannot let a queued answer age into
    `expired`); an answer's deadline is judged on its arrival on the queue. Each in-flight
    challenge is a heap-owned call object (its `ClientContext`, `ClientAsyncReader` and buffers)
    registered in an issuer-owned table under a mutex and freed only when its final tag comes
    back from the queue. The call object, and each verifier queue entry, holds a
    `shared_ptr<AgentSession>` (the registry's own holder type) plus the challenge's
    `command_id`; every write to the answer slot and every transition first checks under
    `stream_mu` that the session's current challenge id is still that `command_id`, and does
    nothing otherwise, so a session uninstalled or replaced by a full Register while its call is
    in flight or its answer is queued is never written (an ASan test uninstalls a session, by an
    expiry followed by a full Register for the same agent, in both states). A call is created and started on the queue only while that mutex is
    held and the table is not `closed`. `stop()` takes the mutex, sets `closed` (a pass that then
    tries to start a challenge resolves it `send_failed` instead) and calls `TryCancel` on every
    entry; the polling thread keeps running `Next()` and lets each cancelled call reach its final
    tag, issuing its `Finish` as usual, until the call table is empty (bounded by the cancel
    latency, not the client deadline); only then does `stop()` `Shutdown()` the queue, drain
    `Next()` until it returns false and join the polling thread, so no operation is ever started
    on a shut-down queue. Verifier threads check the issuer's stop flag before each job and
    between revocation retries; once it is set, queued answers are discarded unverified (their
    sessions are left to the restart path, as the sweep's pending ones are) and no new resolution
    side effect starts, so the pool's join waits for at most one in-flight read or lease per
    thread (4 + 10 + 30 s), alongside the pass and inside the issuer's 64 s figure. All of this
    is within the issuer's stop stage and so before `gw_mgmt_pool_` is destroyed; the
    queue, its thread, the verifier pool and the call objects are slice 11's Resource Ledger
    entries (with the session holders above), with an ASan/TSan `stop()` test holding the full
    concurrency in flight (no gRPC assertion as `Finish` runs during the drain), stopping with
    the revocation read held slow and the verifier queue full (the join inside the bound), and
    racing a
    pass that starts challenges at full rate (no assertion; the drain bounded by the cancel
    latency, not the client deadline), and a test that holds an issuer
    pass in a slow lease past the expiry while honest answers are queued (all `verified`). The
    challenge start rate is the lower of the issuer's issuance rate (two Postgres operations per
    challenge, D8) and `--reattach-challenge-concurrency` divided by the challenge round trip;
    the default concurrency, 256, is unmeasured and sized by Little's law as `--reattach-rate` ×
    the expected round trip (2,000/s × about 100 ms is 200), which slice 11 measures on the S1
    rig. In-flight challenge forwards are also capped per upstream gateway peer (the
    transport-authenticated leaf SPKI from `grpc_peer_evidence.hpp`, the identity the
    gateway-peer guard pins and the re-target check uses; never the gateway-asserted
    `gateway_node` string, which a hostile gateway could multiply; gateways sharing one
    certificate share one cap) at the concurrency divided by the connected peers, with a floor of 8, so one blackholed or hostile gateway cannot hold
    every slot. The global `--reattach-challenge-concurrency` still binds when the per-gateway
    floors sum above it; a change in the connected-peer count recomputes the per-peer cap
    for new starts only, never cancelling a call in flight. The global and per-gateway counts are
    owned by the call table: a slot is charged at start to the upstream peer recorded on the call
    object (the peer whose adopt installed the session) and released only when that call's final tag returns, never at resolution; any
    resolution while the call is still in flight (`superseded`, `capacity`,
    `expired`) calls `TryCancel` on it, so the slot is held for the cancel latency, not the client
    deadline. The 40-gateway blackhole test asserts the in-flight count per peer never exceeds its
    cap, across a re-target included, and a test with one peer asserting 40 `gateway_node` values
    asserts a healthy gateway's sessions all verify. A challenge that cannot start because
    of other gateways' occupancy is requeued, and if it is still requeued at its CONNECTED-wait
    deadline it resolves `capacity` (uninstalled, the record kept, not audited, not in the
    per-agent back-off); the backlog admission below is computed per gateway so that is the
    exception. A session gets one challenge per CONNECTED-identified `gateway_node`: a duplicate
    CONNECTED is a no-op; a CONNECTED naming a different `gateway_node` is accepted only from the
    gateway peer whose adopt installed the session (from any other peer it is counted and
    ignored), and it resolves the pending challenge `superseded` (not audited, not in the
    back-off) and uninstalls the session with the record kept, so the agent is challenged afresh
    through the gateway's own reattach. Slice-11 tests run a reattach wave with one blackholed and
    one healthy gateway, and again with 40 gateways at the default concurrency, and assert every
    healthy-gateway session `verified` with no back-off entries; and send three re-targeting
    CONNECTEDs from a second gateway during a pending challenge and assert the agent's back-off
    count stays 0 and the session verifies through the gateway that holds it. Challenges take priority over tag and topology resyncs on the issuer (a resync for an
    unverified session is useless). When the queued challenges could not start before their
    expiry at the measured start rate, the reattach handler answers `RATE_LIMITED` (step 1's
    neutral refusal, with its backlog-aware `retry_after_ms`) instead of admitting a session that
    would resolve `send_failed`; a challenge that cannot start
    before its expiry resolves `send_failed` and is handled as a failed forward (below:
    uninstalled, the record kept). Each challenge is counted under exactly one outcome; a
    slice-11 test saturates the concurrency and asserts `send_failed` only, `expired` unchanged,
    the record kept and `YuzuStateSignatureRefused` quiet. The answer is taken from
    that forward's `SendCommandResponse` stream; it is never ingested, exec-tracked or stored. The
    polling thread does no blocking work: it records the answer and its arrival time on the
    session's challenge state under `stream_mu` and hands it to the verifier, a bounded pool
    (four threads, unmeasured) owned by the issuer and joined in its stop stage, which runs the
    signature check and the revocation read with its in-expiry retries. A challenge accepts
    exactly one answer, by the same rule on both paths: the first TERMINAL `CommandResponse`
    whose `command_id` is the challenge's and whose plugin field is the challenge reply's fills a
    single slot that is never overwritten. Non-terminal frames (status `RUNNING`, the `__timing__`
    and `__keepalive__` sentinels included) are discarded on the polling thread without filling
    the slot or reaching the verifier, and a gateway call that carries more than four of them is
    cancelled, so a gateway cannot stream non-answers until the client deadline. Once the slot is
    filled the gateway call is finished or cancelled, and any further message is dropped
    unverified and counted (`yuzu_server_reattach_challenge_extra_answer_total`). The agent
    answers `__session__.challenge` inline in its reserved-name dispatch, as it does `__resync__`,
    writing exactly one terminal frame and no `__timing__` frame; a slice-11 test forwards a
    `RUNNING` `__timing__` frame before a valid answer and asserts `verified`. The verifier's queue therefore
    holds at most one entry per `challenge_pending` session, bounded by the pending gauge's bound,
    and slice 11's Resource Ledger entry for the pool names that bound; a slice-11 test streams
    many answers on one gateway challenge and repeats a direct agent's reply, and asserts one
    verification each, the extras counted and other sessions' verification latency unchanged. A direct
    agent's answer, which arrives on its Subscribe stream, is recorded and handed over the same
    way. The sweep never resolves `expired` for a session whose answer arrived inside the
    deadline; that session is left to the verifier, which resolves `verified`, `bad_signature`
    or, still degraded at its bound, `degraded`. A slice-11 test holds the revocation read slow
    past the expiry with the full concurrency of honest answers queued and asserts each
    `verified` or `degraded`, never `expired`. The containment re-application after verification goes through the
    same bounded forwarder;
  - steps 5 and 6 still run, so the server can send the challenge, but the session is installed
    `challenge_pending` and its route row is written `challenge_pending`. Until the agent's
    signature over the challenge verifies, the route-directory reader's `routable` predicate
    refuses the row, so the CONNECTED re-announce publishes no route. The registry has three
    sends, and every dispatch surface (operator dispatch through `dispatch_confined_arms`, the five
    cascade sites, the legacy Broadcast forwarder, the schedule runner, the policy evaluator, the
    Guardian push and every `SystemReservedPush`, `__resync__` included) reaches one of them:
    `send_to`, `send_to_all` (the broadcast send, which does not call `send_to`) and
    `send_via_directory`. `send_to` and `send_to_all`'s per-session loop both refuse a
    `challenge_pending` session through one shared predicate, and `send_via_directory` refuses it
    through `routable`. The predicate is fail-closed: it admits a session only when its challenge
    state is `verified` or `not_required`, so `pending` and every terminal outcome are refused,
    and `routable` refuses the row on the same rule. `not_required` is written only by the direct
    `Register`/`Subscribe` install on the server's own agent listener; no Proxy* path, adopt CAS
    or replay ever writes it, and the field has no default-constructed admitted value (it starts
    `pending`). From wave 2 the gate covers every session a
    gateway delivers, ProxyRegister and ProxyReattach alike: a gateway session from a full Register
    is installed `challenge_pending` too and is admitted only once D5's session-start challenge
    verifies (ADR-0074 wave 2 gates the route write on that signature for every session), so a
    hostile gateway cannot skip the post-reattach challenge by sending a full ProxyRegister for an
    enrolled agent. ADR-0074 must define that session-start challenge as this mechanism (the same
    carrier, verifier and session fields); until it does, slice 11 cannot ship. A direct session
    is authenticated by the agent's own mTLS connection to the server, with no gateway between, and
    is installed `not_required` (ADR-0074 leaves the direct port open). A slice-11 test asserts a
    direct session dispatches with no challenge and that no ProxyRegister or ProxyReattach path
    can install `not_required`; another sends a
    forged full ProxyRegister for an enrolled agent and asserts zero sends and no published route
    until its challenge verifies. The one exemption is the `session_challenge` push, sent through the
    issuer's `send_system_reserved` variant (D8) with the challenge flag, never a fourth send
    path. The issuer treats such a session as not installed (D8);
  - `challenge_pending` is an authentication gate, not an enablement gate, so it refuses the
    protective actions too (the challenge itself excepted, by its flag, not by its protective
    status): the quarantine row's rule that no enablement gate refuses the
    protective set does not reach it, because a send to an unverified session may be a send to a
    gateway impersonating the device. A quarantine stored before or during the window is
    re-applied on verification from the stored record through `redispatch_stored_containment`,
    never from a caller-supplied value. A fresh operator quarantine refused during the window is
    written to the store as today (the store write does not depend on reach, and REST
    `POST /api/v1/quarantine` is record-only and never dispatches, so it is unaffected). MCP
    `quarantine_device` answers through `quarantine_response_shape`, not the cascade sites, so a
    refused fresh quarantine keeps today's `unconfirmed_retryable` answer with `challenge_pending`
    named in its detail. For ordinary dispatch, `challenge_pending` is a new zero-reach cause at
    all five cascade sites. It is a per-target refusal decided at send time, after targeting,
    counted like `quarantined`, and ranks after `os_gate_unreadable` and before `quarantined` in
    origin/dev's order (`invalid_scope`, `containment_unreadable`, `route_unreadable`,
    `os_gate_unreadable`, then `challenge_pending`, `quarantined`, `plugin_not_found`,
    `kill_switched_os`). It is retryable: MCP `execute_instruction` gains an output-schema arm with
    an `agents_challenge_pending` count and a `retry_after_ms` of `--reattach-challenge-timeout`
    (30,000 at the default; a challenge resolves within it once sent), checked by
    `scripts/ci/check-mcp-retry-hints.py`, and its description names the cause; `/api/command` and
    the legacy forwarder answer the same reason through the A4 envelope with the retryable status
    `os_gate_unreadable` uses. Slice 11 amends the `ConfinedDispatchOutcome` doc comment, the
    `docs/mcp-server.md` cascade bullet and the zero-reach row of
    `.claude/routed-concerns-access-control.md`, and a test at each of the five sites pins the
    rank;
  - **locking.** The challenge state, the verified epoch, the bound key and the per-kind sequence
    floors (D16) live on the `AgentSession` under its `stream_mu`, the lock `send_to` and
    `send_to_all` already read routing fields under; slice 11 amends the `AgentSession`
    publication-discipline comment in `agent_registry.hpp` to list them. Resolving a challenge is
    one transition, from `pending` to `verified` or to any one terminal outcome (`bad_signature`,
    `cert_invalid`, `expired`, `degraded`, `send_failed`, `superseded`, `unsupported` or
    `capacity`), taken under that lock; only the winner runs its side effects, so a late
    answer cannot revive an expired session and an expiry cannot tear down a verified one. A
    gateway session's state is written `pending` when it is constructed, before it is inserted
    into the session map under `mu_`, never afterwards, so no send can observe it in an admitted
    state first (a TSan test races `send_to_all` against a gateway ProxyRegister install and
    asserts zero sends). A winning terminal transition writes the challenge state under
    `stream_mu`, and because the send predicate admits only `verified` or `not_required`
    sessions, that write alone takes the session out of every send at once.
    Removing it from the registry's session map happens afterwards in the registry's existing
    lock order, `mu_` then `stream_mu`, re-checking that the session is the same one; `mu_` is
    never taken while `stream_mu` is held, and the amended `AgentSession` comment states that
    order. The Postgres tombstone and record write wait for the lease. Slice 11's TSan tests race verification against
    expiry (exactly one outcome counted, a consistent route row), and race a dispatch against a
    failed transition whose lease write is blocked, with a `set_stream` for the same agent in the
    race (zero sends, no lock inversion);
  - a session that is uninstalled or replaced while its challenge is pending (a full Register for
    the same agent, a disconnect, a newer reattach) has its challenge resolved `superseded` under
    `stream_mu` in the same step (counted, not audited), so a late answer for it fails the
    challenge-id check and never verifies; an ASan/TSan test replaces a pending session by a
    full Register and a fresh reattach, delivers the old session's genuine answer, and asserts
    zero sends to the new session and its row still unroutable;
  - on verification the server clears `challenge_pending` on the session and, by a write
    conditional on the session id and the challenge id (as the failure writes are), on the route
    row, then runs the #3425 reconnect reconciler's containment re-application and marks a tags
    resync (D16), both for the verified session only: a containment re-dispatch refused during the
    window is re-fired, never dropped;
  - **failure ends the session for good.** A signature that fails to verify, or no answer within
    the expiry, makes the server uninstall the session, tombstone its route row and, in the same
    transaction, clear the `AgentRegistrationStore` record's `session_id`, itself; it does not rely
    on the gateway closing the stream. Both writes are conditional on the failed session's id (the
    record's `session_id` still equal to it; the route row's existing session-fenced tombstone), so
    a newer session from a full Register that lands first is never cleared; a write that matches no
    row is counted as already superseded, not as an error. The gateway's next targeted replay for that session then
    gets `NO_RECORD`, which closes the agent's stream, so the agent registers again through the
    full path under its jittered reconnect backoff, and the session is never reattached and
    challenged again in a loop. A degraded read while verifying (the revocation check, or the
    store) is neither `bad_signature` nor `expired`: the check is retried within the expiry, and
    if it is still degraded at expiry the session is uninstalled without clearing the record,
    counted `degraded`, and the agent may reattach again under `--reattach-rate`. A challenge
    whose forward fails (a transport error, or the gateway reporting `not_connected` or
    `agent_disconnected`) is not retried: the challenge resolves at once through the same
    transition, counted `send_failed`, and is handled like `degraded` (uninstalled, the record kept),
    because nothing was learned about the agent. The keep-record outcomes that can repeat for one
    agent cannot loop unbounded: the replica counts consecutive `send_failed`, `cert_invalid`
    (expired or not yet valid) and `unsupported` outcomes per `agent_id` in memory; `degraded` is
    never counted, because the revocation read is the server's own and a `degraded` is never the
    agent's fault, and `capacity` and `superseded` are never counted either. The uncounted
    server-side causes are instead paced at reattach admission, server-wide: before the adopt CAS,
    while the replica's revocation-read breaker is open, a reattach answers `RATE_LIMITED` with a
    jittered `retry_after_ms` of 30 to 60 s and writes nothing, counted on
    `yuzu_server_reattach_admission_refused_total{reason="revocation_degraded"}`
    (registered at 0), so a degraded store produces no adopt-and-uninstall churn and no route
    writes into a degraded pool (a kill switch is not a cause: the challenge carrier is a
    protective pair, which no switch holds back); a slice-11 test holds the breaker open for
    10 min and asserts the adopt writes stay bounded by that pacing and verification resumes
    within one `retry_after_ms` of its closing. The per-agent count is kept
    in a map kept apart from the session (it survives the uninstall that each counted outcome
    causes), reset on `verified`, an entry expiring 30 min after its last failure (twice the
    back-off cap, so an agent held at the cap keeps its count), and the map
    capped at the replica's held-session high-water mark with oldest-first eviction. After three
    in a row that agent's reattach answers `RATE_LIMITED` with `retry_after_ms` doubling from
    30 s to a 15 min cap. The count is per replica, so a reattach balanced onto another replica
    starts again at zero; the cost is then bounded by `--reattach-rate` on each replica. A
    slice-11 test answers four reattaches of one agent with an expired leaf and asserts the fourth
    answers `RATE_LIMITED` with 30 s, and that a later `verified` resets the count; another holds
    the revocation read degraded across four reattaches and asserts no back-off, the next
    reattach after recovery admitted at once;
  - **expiry is swept, not timed per challenge.** The issuer's pass (D8) scans `challenge_pending`
    sessions past their deadline and resolves each through the transition above; there is no
    per-challenge timer and no detached thread. The tombstone and record write runs on a bounded
    lease outside every registry lock, and it adds no shutdown stage (the issuer's join already
    bounds it); a stop with challenges pending leaves them to the restart path, and a slice-11
    test checks `stop()` joins cleanly with one pending;
  - every outcome is counted (`yuzu_server_reattach_challenge_total{outcome}`, with
    `verified|bad_signature|cert_invalid|expired|degraded|send_failed|superseded|unsupported|capacity`, and
    the gauge `yuzu_server_reattach_challenge_pending`, at most min(`--reattach-rate` ×
    (`--reattach-connected-wait` + expiry), the sessions held), and the gauge
    `yuzu_server_reattach_challenge_oldest_pending_seconds`). Every `bad_signature` writes an `agent.reattach.challenge` audit row through
    `audit_token`, naming the agent and the gateway peer, never suppressed: an honest agent never
    produces one, so it cannot flood. The classification order is fixed: (1) the certificate is
    taken from the server's own issuance records for this `agent_id` (`CaStore`); an answer may
    name one only as an index into those records, never supply it; (2) the signature is verified
    under that certificate's key; (3) only an answer whose signature verifies is classified by the
    certificate's validity. Such an answer whose certificate is revoked, expired or not yet valid
    on the server's clock is `cert_invalid`, never `bad_signature` (D16 makes the same rule, in
    the same order, for state content): a revoked one clears the record as a failure does, an
    expired or not-yet-valid one keeps it (the agent renews through ADR-0074 D6). Any answer whose
    signature does not verify under a certificate this server issued to this agent is
    `bad_signature`, whatever certificate it names, so a forger cannot choose the less-alerted
    class. Slice-11 tests answer honestly with an expired leaf (`cert_invalid`) and forge an
    answer naming the agent's expired leaf (`bad_signature`, its audit row and the page). A terminal frame carrying the challenge's id with an empty or
    other plugin field (an agent older than slice 11 answers an unknown reserved command
    `REJECTED`) is `unsupported`: the call ends, the session is uninstalled and the record kept,
    with no `bad_signature` row. `cert_invalid`, `expired`, `degraded`, `send_failed` and
    `unsupported` write one at most
    once per (agent, gateway peer, outcome) per 10 min, the suppression map bounded by the sessions
    held; later ones are counted only, as the ADR already declines to audit reconnect-storm
    outcomes row by row. A slice-11 test runs an `expired` through one gateway and then a
    `bad_signature` through another within 10 min, and asserts two rows, the second naming the
    second gateway;
  - tests assert the exact send set: a reattached, unverified session receives no operator,
    scheduled, policy, Guardian or system-reserved command, broadcast included, and a quarantined
    device gets its containment re-applied after verification; a session whose challenge expires
    is not reattached a second time and its next session comes from a full Register; a
    blackholed gateway management plane during a reattach wave leaves the forwarder count
    bounded; and the challenge and its signed answer survive a real gateway relay byte for byte.
  Until wave 2 lands, a reattached session, and the route its CONNECTED re-announce writes, carry
  the route-claim risk stated in ADR-0074 Conflict 1, which ADR-0074 lists for explicit
  acceptance at its sign-off and which holds only until its wave 2 (D5): a compromised gateway
  with a valid certificate can reattach any enrolled agent whose route row is not held by a
  different live session, and claim that route.

**What the server persists: `AgentRegistrationStore`.**
- **Placement.** Born on Postgres, schema `agent_registration_store` (ADR-0006/0008 naming,
  ADR-0012 store contract, `docs/postgres-store-playbook.md`). Construction fails closed per
  ADR-0007/0012.
- **Table `registrations`:**
  - columns: `agent_id TEXT PRIMARY KEY`, `session_id TEXT NOT NULL` (the session of the
    registration that wrote the row), `hostname`, `os`, `arch`, `agent_version`,
    `scopable_tags JSONB` (as the agent sent them; filtered again on every install, step 6),
    `plugin_set_hash TEXT NOT NULL`, `registered_at BIGINT NOT NULL`;
  - `registered_at` is authored by Postgres `now()` in SQL, never the replica's clock (the ADR-2002
    #3715 DB-clock rule);
  - no secret is stored: no enrollment token, CSR, certificate or attestation;
  - no `cluster_id`: it is a per-connection routing fact, not a registration fact, and it comes
    only from the CONNECTED re-announce that follows a reattach. Storing it would be the gateway
    affinity D16 says reattach does not add.
- **Table `plugin_sets`:**
  - columns: `plugin_set_hash TEXT PRIMARY KEY`, `plugins JSONB NOT NULL`;
  - the PluginInfo list is stored as the agent sent it, before any server-side normalisation, so
    that reattach derives the session's plugin facts through the same code as Register (step 6);
  - the list is interned by a SHA-256 over its canonical encoding;
  - PluginInfo is compiled into the agent, so a fleet has one row per (version, OS, build), not one
    per agent. Replicas cache rows by hash in memory; the table is immutable per hash.
- **Writes.** One upsert of the agent's row, plus an insert-if-absent of its plugin set, in one
  transaction, after every successful fresh registration (direct `Register` and `ProxyRegister`).
  - It runs synchronously in the registration handler, after the session is installed and before
    the RPC returns, with the store's bounded lease acquire (ADR-0012). On `ProxyRegister` it runs
    inside `registration_lock_for(agent_id)`; direct `Register` has no such lock today. It is not on
    the enrollment decision.
  - `registration_lock_for` is per replica, so it does not order a Register on one replica against
    a reattach on another. The session binding does: a reattach installs only from a row written by
    the session it presents (step 4).
  - A failed write is logged and counted (`yuzu_server_agent_registration_store_failed_total{op}`)
    and the registration proceeds. A failed upsert leaves the previous row, which names the previous
    session, so the agent's next reattach answers `NO_RECORD` rather than installing stale plugin or
    tag facts, and the agent re-registers.
  - **Cost at storm rates.** It is one transaction per registration, so it runs at the Register
    rate: during a gateway-restart reconnect storm inside ADR-0074 D14's 60-second target, about
    1,700 per second for 100,000 agents fleet-wide. The `registrations` row changes on every
    registration, because `session_id` does, so the upsert cannot be skipped as unchanged. The
    `plugin_sets` insert is skipped when the replica's in-memory cache already holds the hash, and
    is otherwise an insert-if-absent. The write's bounded lease acquire adds to Register latency
    under pool contention; it is measured with the combined rate in D8. A lost write is paid back
    later, as one reconnect: the agent's next reattach answers `NO_RECORD`, and the agent pays a TLS
    handshake and a full Register.
  - Reads on reattach fail closed (step 4).
- **Backup and restore.** The schema is in the standard Postgres backup scope, like every
  server store. After a restore, rows whose `session_id` no longer matches the session an agent
  presents answer `NO_RECORD`, and those agents re-register once.
- **Lifecycle and retention.**
  - A `registrations` row persists until the agent is decommissioned. There is no retention pass:
    the table holds one row per agent that has registered, the same population and lifetime as the
    agent's enrollment record, and a row is only useful while that agent may still reattach. A
    device retired without a decommission keeps its row, as it keeps its enrollment record; the
    decommission cascade is the erasure path. No clock-guarded-retention apparatus applies,
    because nothing is deleted on a wall-clock cutoff.
  - Rows are deleted by the agent decommission cascade (`server/core/src/agent_decommission.hpp`).
    The header's four mandatory steps all apply: (a) append the store to
    `AgentDecommissionStores`; (b) register it in `agent_decommission.cpp`'s registration list;
    (c) bump `kCascadeStoreCount` in `tests/unit/server/test_agent_decommission.cpp`; (d) add it
    to the blast-radius lists in `sle_routes.hpp`/`.cpp`, `rest_api_v1.cpp`'s delete block,
    ADR-0024 Decisions 9 and 11, and `docs/user-manual/rest-api.md`.
  - **Cascade against a concurrent registration.** The cascade's delete does not take
    `registration_lock_for`. A registration that commits after the delete re-creates the row. That
    is by design: an agent still connected after a decommission re-registers and is present
    again, as it repopulates the cascade's other per-agent stores until a decommission tombstone
    exists (`agent_decommission.cpp`). A reattach that reads after the delete answers `NO_RECORD`.
  - `plugin_sets` rows are never deleted. They are bounded by the number of distinct agent builds,
    so no retention pass applies to them either. They hold no per-agent data.
- **HA.** The record is fleet-wide, so a reattach succeeds on **any** replica. Today a replay needs
  the stored request, so it can only come from the gateway that holds it. `OfflineEndpointStore`
  presence and `AgentRegistry` presence are unchanged; `gateway_route_store` is unchanged until
  slice 11, which adds one persisted state (below). The registry's
  per-replica `AgentSession` is rebuilt from the record exactly as from a Register.
- **`gateway_route_store` from slice 11 (ADR-0074 wave 2).** The route row gains a
  `challenge_pending` boolean column in a new versioned migration step, defaulting to false for
  rows written before it (those sessions predate wave 2 and are re-established through the clean
  break). It has one writer per transition: the shared adopt CAS (step 5, used by ProxyReattach and
  by a wave-2 ProxyRegister) writes it true; the verification transition clears it by a write
  conditional on the session id and challenge id; the failure path's session-fenced tombstone
  removes the row. `routable` adds `NOT challenge_pending` to its in-SQL predicate, which stays
  DB-clock-authoritative and fails closed on a degraded read as the store does today (ADR-0012). A
  slice-11 test asserts a direct Register never writes the column true and a gateway adopt always
  does.
- **Not merged into `OfflineEndpointStore`** (`server/core/src/offline_endpoint_store.hpp`), though
  both hold hostname, os, arch and version. That store is written on every heartbeat for presence.
  This one is written once per registration for replay. Separate owners keep the per-heartbeat write
  narrow. A later change may make the presence store read identity from this one.

**Storm behaviour after a server restart at 100k agents.**
1. **The gateway replays sessions as ids.** Pacing is the existing replay start jitter and permit
   concurrency. The server adds a per-replica token bucket, `--reattach-rate`, default 2000/s.
   An over-rate call answers `OK` with refusal `RATE_LIMITED` and `retry_after_ms` (at least 1 s,
   D14 step 1), and the gateway requeues the session after a full-jittered share of that delay
   without touching the breaker. It is not answered
   `RESOURCE_EXHAUSTED`: the gateway counts that status as a breaker failure today
   (`yuzu_gw_upstream:record_result/2`), so a reattach storm would open the breaker. Each reattach
   costs one lock, one enrollment-status read, one route CAS and one primary-key read, with the
   plugin set usually cached, and the `announce_connected` route write of the CONNECTED
   re-announce that follows it (four Postgres operations, D8). That is lighter than today's ProxyRegister replay, which carries a 9 KB, 69-plugin
   request.

   **Throughput** is min(`--reattach-rate`, gateways × `upstream_replay_concurrency` / per-call
   latency). The replay concurrency defaults to 24, half of `upstream_register_concurrency`'s 48
   (`yuzu_gw_upstream_regulator.erl`). So one gateway at 50 ms per call reattaches about 480 agents
   per second, and 100k agents behind one gateway take about 3.5 min; spread over ten or more
   gateways they reach the 2000/s server cap and take about 50 s. A targeted replay queue holds at
   most 10,000 agents per gateway (`registration_replay_queue_max`); a verdict that overflows it is
   dropped and counted `queue_full`, and a later verdict queues those sessions again. The 2000/s
   default and the per-call latency are unmeasured.
2. **Tags follow.** An agent that has not reattached yet has no installed session, so it holds no
   mark (D8: such a mark is dropped and re-made by its next heartbeat after the reattach), and tag
   issuing trails the reattach wave. At 2000/s per replica it adds about 50 s of issuing for
   N = 100,000 at that rate, and tags converge in about two minutes after an agent's reattach
   (upper-rate figures; D8).
3. **Topology follows.** `__resync__.topology` runs at 200/s per replica, about 8 min for
   N = 100,000.
4. **Agents do not reconnect** in steady state. Reattach is invisible to the agent's connection:
   no stream is closed and nothing is re-sent. It is not invisible to operators, who see the
   effects summarised under *Consequences, Operator-visible behaviour after a server restart*. Only
   `NO_RECORD` agents reconnect, under jittered backoff.

   After this release every agent has registered at least once (no back-compat: agents are
   upgraded with the server, and the upgraded agent's first connection registers fresh), so
   `NO_RECORD` is the exception: lost writes, and agents that never re-registered since a
   decommission cascade.

This is a server restart, not a gateway restart: agents keep their connections, so ADR-0074 D14's
60-second full-reconnect target is not consumed by it.

**Gateway owner restart.** `yuzu_gw_agent_sup:restore_args/1` (about l.315) restores from the ids
row, not a stored request, and re-registers through reattach, like any replay.

**Management plane: `ListAgents`, `GetAgent` and `QueryInventory` are retired** (owner ruling
2026-10-26).
- **Why.** They are the only readers of the gateway's hostname and plugin data
  (`yuzu_gw_mgmt_service.erl`: `list_agents/2`, `get_agent/2`, `query_inventory/2`). The server
  calls only `SendCommand` (`gateway_mgmt_stub_pool.hpp`); a search of `server/core/src` at
  `51f08447d` finds no call to the other three.
- **What stays.** `SendCommand` and `WatchEvents` stay live. The three retired RPCs and their
  request and response messages also stay in `proto/yuzu/server/v1/management.proto` (and both
  gateway copies, `gateway/priv/proto/management.proto` and
  `gateway/priv/proto/yuzu/server/v1/management.proto`), marked `option deprecated = true;` with a comment naming ADR-0073 (D15: no proto
  subtraction). The gateway answers them `UNIMPLEMENTED`. The gateway gpb module is regenerated.
- **Where agent views come from.** The server's REST and MCP surfaces are the only agent views.
  No back-compat.
- **Status.** The retirement is gateway-only and needs no server change, because the server never
  called these RPCs. It waits for this ADR to be Accepted (decided by the owner on 2026-11-03,
  recorded in ADR-0074's wave 0; slice 0b, open point 17). It is not on `dev` at the time of
  writing.

### D15. No proto subtraction (owner ruling 2026-10-26)

"Proto subtractions are breaking, so we should just not use the field, not remove it from the
protobufs." Nothing this ADR retires is deleted or `reserved`:
- `HeartbeatRequest.status_tags` (3) and `fleet_snapshot_json` (4): `[deprecated = true]`, not
  populated, ignored;
- management `ListAgents`, `GetAgent`, `QueryInventory`: `option deprecated = true;`, the gateway
  answers `UNIMPLEMENTED`; their request and response messages: `option deprecated = true;`, unused.

Each carries a comment naming ADR-0073. New fields, messages and RPCs are added as usual. The ruling
is about the schema only; behaviour toward old agents is still no back-compat (D10). `proto/buf.yaml`
enforces it with the `*_NO_DELETE` breaking rules.

### D16. Relationship to ADR-0074

ADR-0074 is the transport-security and topology decision for the same gateway. This ADR changes what
crosses the agent connection; ADR-0074 changes how the connection is authenticated and where it
lands. The two are kept consistent as follows.

- **Budget.** ADR-0074 D14 is the budget this ADR is measured against: 100,000 idle agents per
  8-core, 16 GB gateway, and the 64 KiB-per-agent CI regression check including the kernel. This ADR
  removes the per-agent payload terms (the snapshot binary, the tag-decode heap, the retained
  Register). It does not by itself meet the check. Of the remaining live state, kTLS (ADR-0074 D8)
  addresses the TLS term (fewer processes per agent). ADR-0074's memory measures do not address
  live state: the collection after an agent-count drop and `malloc_trim` reclaim garbage and
  allocator slack. ADR-0074's wave 0 hibernation work (decided by the owner on 2026-11-03) names
  measures for the agent listener (HPACK send table off and receive table at 4096 bytes; no
  per-message Cowboy hibernate, replaced by an idle-only compaction sweeper; see ADR-0074's
  Delivery plan, wave 0), the TLS socket (it hibernates after 5 seconds), the per-agent
  owner (it hibernates) and the relay (it collects its garbage when idle). The inet port and buffer
  and the index rows still have no named measure in either ADR.
- **State.** Both ADRs use the same rule: no per-agent state beyond the connection. Fleet-level state
  any gateway could rebuild is allowed (ADR-0074's Conflict 5, decided 2026-10-29).
- **Signing.** ADR-0074 D5's scope was decided on 2026-10-29: the server signs every command and
  the gateway list, the agent signs every result, and the agent signs a per-session challenge.
  Liveness heartbeats stay unsigned. That scope, as ADR-0074 states it at its governed head, does
  not include `ReportTopology` or the state tags; ADR-0074 accepts unsigned heartbeats as
  **liveness** only, and it lists "honest heartbeats" among what D5 does not give.
- **Signed state content (decided by the owner, 2026-10-30; lands in ADR-0074 wave 2).** The agent
  signs its state content with its D5 agent key, and the server rejects anything a gateway
  altered. The requirement:
  - every `StatusTags` payload the agent sends on a heartbeat (a delta or a full set) is signed
    together with the heartbeat's `TopologyDigest`, and every `TopologyReport` body is signed;
  - **placement.** The signed content travels as one agent-serialized `bytes` envelope per
    message (for a heartbeat: the `StatusTags` bytes, the `TopologyDigest`, the binding fields
    and the signature; for `ReportTopology`: the body, the binding fields and the signature) that
    the gateway passes through unchanged. A signature over bytes a relay decodes and re-encodes
    would not verify, which is why the envelope is opaque; coalescing is not the hazard, because
    keep-newest (D4) only drops whole heartbeats. The envelope fields are additive (no
    subtraction); the typed fields they supersede are deprecated and ignored from wave 2, and both
    proto copies and the gateway's `*_pb.erl` carry the new fields. `session_id` stays an
    unsigned top-level field on `HeartbeatRequest` and `TopologyReport`, because the gateway admits
    on it; a signed copy rides in the binding and must match it. The gateway's
    `yuzu_gw_heartbeat_buffer:estimate_bytes/1`, which sums named fields only, counts the heartbeat
    envelope, so the per-heartbeat oversize drop, the buffer byte cap and chunk packing keep
    bounding the state payload (an EUnit case drops an over-cap envelope as oversize). The agent
    caps a topology body at 2 MiB less a 4 KiB envelope allowance, so a signed report always fits
    the `ProxyTopology` route's 2 MiB message cap;
  - **binding.** Each signature binds the agent id, the session id, the nonce of the session's
    most recently verified D5 challenge (its challenge epoch: at session start, or after a
    reattach, D14), the payload kind, and a per-kind sequence (one for heartbeat state, one for
    `TopologyReport`, since they travel on different paths) that the server requires to increase
    within the epoch. Every send, a retry included, is re-signed with a fresh sequence. The
    per-kind floors and the verified epoch live in the installed session record (the
    `AgentRegistry` session), never in the `AgentHealthStore` entry: they are dropped only when
    the session is uninstalled, so the 90 s prune of a health entry with a live session leaves
    them intact. A restart or a replica change loses the session record, and the session then has
    no verified epoch on that replica until a challenge verifies (a Register's, or the
    post-reattach one, D14), so a payload signed under an earlier epoch is refused whatever the
    floor. A test withholds heartbeats past 90 s and then replays an older in-epoch signed full
    set; it is refused as `replayed`;
  - **until the challenge verifies, no state content is accepted.** A session with no verified
    epoch on this replica (a fresh Register, or a reattach whose challenge is pending) applies no
    `StatusTags` and no digest and pushes no body; they are counted `unverified_session`. After
    verification the server marks a tags resync, and the first signed full set under the new
    epoch becomes the base. `RegisterRequest.status_tags_pb` is therefore not trusted state from
    wave 2: the agent has no session id when it builds Register (the server mints it), so that
    payload cannot be bound, and it is ignored and counted `unverified_session`; from wave 2 the
    agent stops populating it (deprecated, never removed), so about 4 KB per Register is not sent
    to be dropped. This costs one tags resync per registration, not only per server restart: a
    gateway restart or reconnect storm now issues N tag resyncs, at the issuer throughput D8
    gives, and *Fleet-gauge semantics* and S1/S3 count that;
  - **order.** For a heartbeat: the raw size cap, then the signature, then decode and the D3 steps.
    For `ReportTopology`: the 2 MiB cap, then session resolution, then the signature, then parse.
    So bytes are authenticated before they are parsed, and an altered payload is counted
    `bad_signature`, never `rejected` or `unverifiable`. Verification runs outside every registry
    and session lock: the verifier copies the epoch, the key handle and the floor out under the
    session's `stream_mu` (D14 *locking*), verifies, then under that lock re-checks that the epoch
    is unchanged and the sequence is above the floor and advances the floor in the same critical
    section; otherwise the payload is `replayed` or `unverified_session`. So two copies of one
    signed payload apply exactly once (a TSan test). On `BatchHeartbeat` a full 3 MiB chunk must
    verify within 1 s of the gateway's 5 s call timeout on the wave-2 rig with the chosen key
    type, measured in slice 11; if it does not, verification moves to a bounded worker pool, never
    to an unbounded one;
  - **old gateways.** A wave-2 server refuses every upstream call from a gateway older than wave 2
    at call admission, before any state is parsed, size-capped or signature-checked, so nothing it
    relays is ever counted `bad_signature` or audited per heartbeat. The check is the gateway
    generation distinction ADR-0074 wave 2 must supply (a wave-1 gateway's certificate admits it
    exactly as a wave-2 one's does today; until ADR-0074 supplies one, slice 11 cannot ship). The
    answer is `FAILED_PRECONDITION` with the message "gateway older than wave 2: upgrade this
    gateway". A gateway older than wave 2 is already deployed, so its reaction is fixed, and on
    origin/dev it does not drain itself: `yuzu_gw_upstream.erl` treats `FAILED_PRECONDITION` as a
    request fault (the breaker neither opens nor recovers, so `/readyz` stays 200) and
    `yuzu_gw_agent.erl` maps it on a reregister to `superseded`, so its agents reconnect through
    it again. Operators must take every pre-wave-2 gateway out of the load-balancer pool by hand
    before the server is upgraded (`docs/user-manual/upgrading.md`); the server-side counter and
    alert show any that remain. The refusal is counted on
    `yuzu_server_gateway_refused_total{reason="pre_wave2"}`, with at most one WARN line and one
    `gateway.upstream.refused` audit row (detail `reason=pre_wave2`, the gateway peer identity
    through `audit_token`) per gateway peer per 10 min, queued to the issuer drain like every
    state-path audit row (below). A slice-11 test has
    a pre-wave-2 gateway relay an envelope-less heartbeat and topology report and asserts the
    refusal counter moves, `bad_signature` stays 0, no `agent.state.bad_signature` row is
    written, exactly one `gateway.upstream.refused` row per peer per 10 min, and
    `YuzuStateSignatureRefused` stays quiet;
  - **refusal.** From wave 2 a payload without a valid signature, a stripped one included, is
    `bad_signature` (`BAD_SIGNATURE` for a `TopologyReport`), never `absent` and never accepted,
    with one distinction for the rollout, scoped by delivery path: a payload carrying no envelope
    at all that arrives DIRECTLY (`via="direct"`) from a session that has never verified a
    challenge is counted `unsigned` instead (an agent older than slice 11, which cannot sign).
    Any envelope-less payload that arrives through a gateway (`BatchHeartbeat`, the proxied
    topology report) is `bad_signature`, whatever the session's verification state: ADR-0074's
    clean break means every gateway agent signs (an un-upgraded agent cannot reach a wave-2
    gateway port), so no honest gateway payload lacks the envelope, and a gateway cannot move a
    stripped payload into the unaudited outcome by stripping before the first verification (a
    fresh Register, or a reattach on a restarted or different replica). An envelope-less direct
    payload on a session that has verified a challenge is also `bad_signature`. `unsigned` is
    refused and withheld exactly as `bad_signature` is, but it does not count toward the
    `rejected` backoff or the three-rejects withholding, writes no audit row and is not in
    `YuzuStateSignatureRefused`; the gauge `yuzu_server_agents_state_unsigned` counts the direct
    sessions whose latest state payload was `unsigned`. For a `TopologyReport` the wire reason
    for `unsigned` stays `BAD_SIGNATURE` (an agent older than slice 11 cannot read a new value);
    only the counter label differs. A slice-11 test strips the envelope through a gateway during a
    pending reattach challenge and during a fresh Register window, and asserts `bad_signature`,
    an `agent.state.bad_signature` row and the `unsigned` gauge unchanged. A `bad_signature`
    applies nothing; like any payload that fails before D3 step 6 it clears the interval map (D3
    step 4), and it counts toward the per-agent `rejected` backoff and the three-rejects
    withholding. A payload whose sequence is
    not above the floor is `replayed`, a separate outcome that counts toward neither, so an honest
    reorder cannot back an agent off. The first `bad_signature` per session writes an
    `agent.state.bad_signature` audit row (agent id, `via`, the gateway peer where known, and the
    payload kind: tags, digest or topology) through `audit_token`; later ones are counted only.
    Rows raised on the heartbeat or topology path (this one and `gateway.upstream.refused`) are
    never written inline: they are queued to the issuer-owned drain exactly as D6's
    `reclaim_conflict` rows are, with the same cap, stop-time drain and WARN-logged loss, and
    counted on `yuzu_server_audit_state_rows_total{verb,result}` with `written|deferred|dropped`;
    a non-zero `dropped` is a lost tamper-detection row and is ticketed by its own rule (D13).
    `agent.reattach.challenge` rows are never written by the verifier pool either: the winning
    transition queues them to the same drain, with the same cap, stop-time drain, WARN-logged loss
    and counter, so the verifier's stop bound (one read or lease per thread) is unchanged and a
    row queued before the stop flag is drained, not skipped; a failed or dropped row never
    withholds the verdict. The slice-11 stop test stops during a `bad_signature` resolution and
    asserts the row is written or `dropped` moves with a WARN line, with the join inside the
    bound. A slice-11 test sends a multi-session `bad_signature` batch with the pool degraded
    and asserts the `BatchHeartbeat` answers inside the gateway's 5 s timeout;
  - **key.** The server verifies against the key of the certificate the session's challenge was
    verified with. That key is parsed once, at verification, and stored on the session with its
    notAfter as an owning, refcounted handle (a `shared_ptr` with an `EVP_PKEY_free` deleter, or a
    wrapper copied out with `EVP_PKEY_up_ref`); a verifier holds its own reference, and a re-bind
    or an uninstall swaps or drops the session's reference under the lock and never frees one a
    verifier holds (an ASan test uninstalls a session during an in-flight verify). Slice 11's
    Resource Ledger lists it. Revocation is checked at the challenge and by ADR-0074's revocation poll, not
    per payload. Until a re-bind, the agent keeps signing with the key bound at the session's last
    verified challenge, and once that certificate passes its notAfter the server refuses state
    content as `unverified_session` (never `bad_signature`, so expiry never feeds the withholding).
    A renewal mid-session re-binds at the next challenge; how and when a renewed
    agent re-answers, and whether it keeps the superseded private key until then, is ADR-0074
    wave 2's to define, and ADR-0074 at its governed head does not yet define it. Until it does,
    with 24-hour leaves renewed at half-life, every session older than about 24 hours has its
    state content refused until it reconnects: slice 11 cannot ship before the re-bind is
    defined, and its tests include a session that outlives two renewals and keeps its signed
    state accepted;
  - the liveness fields (`session_id`, `sent_at`, the fact that a heartbeat arrived) stay unsigned,
    as ADR-0074 D5 decided.
  The agent's signing cost and the server's verification rate are measured in wave 2 at the
  heartbeat rate (N / 30 s per replica, about 3,300 per second at N = 100,000), not only at
  ADR-0074's result rate. Until wave 2 lands, the state content is unsigned and the gap below stands.
- **What that leaves a compromised gateway until wave 2, stated plainly.** Until then, the tag
  delta and the topology digest ride the unsigned heartbeat, and the topology body rides an
  unsigned unary. They carry no integrity beyond the agent's TLS session to the gateway.
  - The state digest (D3) detects loss and coalescing. It does not detect tampering: it is
    unkeyed, and it travels in the same unsigned bytes, so a gateway that rewrites a delta can
    rewrite the digest to match.
  - A gateway can therefore set any state tag value the server will accept as synced. Examples:
    suppress the Guardian generation re-push by reporting the current generation; mask
    `yuzu.dedup_degraded` or `yuzu.ota_signature_refused`; forge or suppress the plugin
    `db_corruption` facts that feed the corruption audit sink.
  - A full set sent in answer to a signed `__resync__.tags` is itself an unsigned heartbeat, so the
    signed command does not make the answer honest.
  - A forged topology digest keeps a host's slot confirmed and its IP claims alive (D6). A forged
    `ReportTopology` body can claim IPs for the agent.
  - This is wider than ADR-0074's accepted heartbeat risk, which is liveness only. The owner's
    2026-10-30 decision closes it at wave 2 (above); until then it is not covered by any row in
    ADR-0074's accepted-risks table as ADR-0074 stands at its governed head.
- **Gateway choice.** ADR-0074 lets agents move freely between gateways. Reattach adds no gateway
  affinity: a reattach succeeds on any server replica (D14, *HA*), and its adopt decision is the one
  ProxyRegister uses. The connection-level precondition in *Server stores* is about the gateway's
  own upstream connection to a server replica, not about which gateway an agent chooses.

## Considered options

1. **Keep the body and the full tag map on the heartbeat** (status quo). Rejected. Liveness carries
   bulk, and the gateway retains both terms as garbage: about 475 KiB binary plus about 310 KiB heap
   per TLS connection in the harness, far above ADR-0074 D14's 64 KiB check.
2. **Agent-only topology hash-skip** (attach the body only on content change, no server change).
   Rejected. Both topology liveness rules are keyed on body arrival, so every quiet host goes stale
   at 90 s and its IP claim lapses at 300 s, a quiet anti-spoof regression.
3. **ADR-0016's transport for topology** (`ReportInventory` / `ProxyInventory`, a proxied unary
   with `content_hashes` and `need_full`): a `fleet_topology` key in `plugin_data`, sent by the
   topology sender rather than the daily scheduler, dispatched out of the inventory handler as a
   typed source is (`typed_inventory_sources.hpp`). Rejected; the cadence is not the blocker (the
   sender, not the scheduler, would decide when to send). The blockers are:
   - **no refusal home.** `InventoryAck` is `received` plus `need_full` (`agent.proto`). D7's
     agent behaviour turns on the reason: `IP_CONFLICT` waits a full floor, `OVERSIZE` and `PARSE`
     are defects, `UNKNOWN_SESSION` retries, and from wave 2 `REPLAYED` re-signs and
     `UNVERIFIED_SESSION` waits for the challenge (D16). Carrying that needs a per-key refusal map
     on `InventoryAck`, read by one source only;
   - **the hash contract inverts.** ADR-0016 §4 never stores the agent's claimed hash as
     authoritative; the server recomputes it from the rows. The topology digest is server-opaque by
     design (D5: Echo computes it, the server never does). One source would hold the opposite rule
     on the same field;
   - **the handler is a Postgres ingest.** Inventory reports take per-source store paths and
     advisory locks (for example the certificate-inventory store's per-agent lock) for daily data; topology is an
     in-memory `FleetTopologyStore` write every few minutes per changed host, and ADR-0016 keeps
     volatile data such as IP addresses out of its hashed sources.

   Its principle (cost tracks change; hash always, body on change) is adopted; its message is not.
   What D7 does share is the shape: `ProxyTopology` resolves sessions exactly as `ProxyInventory`
   does, and both handlers start with the same `onbehalf::enforce` and revoked-peer checks.
4. **Server-pull as the topology main path.** Rejected. At 10k agents × 150 KB, one refresh is a
   1.5 GB burst through the Subscribe streams. Pull-on-view as an addition is deferred (D12).
5. **Topology digest as a status tag** (the ruling's wording). Not chosen; D5 gives the reasons.
6. **Back-compat** (keep parsing fields 3 and 4, fall back on `UNIMPLEMENTED`). Rejected by owner
   ruling. It would also keep every path this ADR deletes.
7. **Tag deltas without a digest** (sequence numbers and acks only). Rejected. The gateway
   acknowledges heartbeats before the server sees them, and it coalesces and can drop them. A
   sequence scheme would need the server's ack to travel back through the gateway on every beat,
   which is per-agent gateway state or a new round trip. A state digest detects every loss and
   coalescing effect at the receiver with an opaque gateway.
8. **Server-opaque tag digest** (trust the agent's digest, as topology does). Rejected for tags. The
   server's merged view *is* the product here, and only a server-side recomputation proves it equals
   the agent's set. The shared `common/include` function removes the two-implementation hazard that
   made opacity attractive for topology.
9. **Every tag on change, including perf and net.** Rejected. Interval values are per-interval
   measurements whose absence is meaningful. Merging would publish stale rates as current.
10. **Longer heartbeat** (60-120 s). Deferred. With deltas, the beat is small, and the interval tags'
    30 s semantics (`/network`, `/dex` performance) would change with it. That is its own decision.
11. **Resync flags in `HeartbeatResponse`, delivered through per-session gateway bits.** This was
    the previous draft. Rejected by owner ruling (no per-agent gateway state). The alternatives
    weighed for the replacement are in D8: (a) a synchronous-response piggyback or a check unary,
    (c) a periodic agent full set, (d) a forced reconnect.
12. **Topology delta encoding** (send only changed rows). Deferred until D13's
    `yuzu_agent_topology_pump_total{outcome}` shows busy hosts dominate bytes.
13. **Topology body over the Subscribe stream.** Rejected. It puts bulk on the longest-lived flow; a
    unary gets its own admission, cap and failure semantics.
14. **Delta-aware gateway coalescing** (compose older and newer deltas in the buffer). Rejected by
    owner ruling (no parsing in the gateway). Keep-newest plus server-side digest repair costs one
    resync per changed agent after an outage under 90 s (one per agent after a longer one, D4), and
    nothing in steady state.
15. **Typed `StatusTags` in the heartbeat.** Rejected for `bytes` (D2), so the gateway never decodes
    tags.
16. **Keep the Register once at the gateway** (a registry row read by replay; about −29 KiB
    estimated; ADR-0074 records about 26 KiB measured).
    Rejected. It still keeps per-agent registration state and the enrollment token, and only removes
    a duplicate. The rejection is of the end state: ADR-0074's wave 0 ships this shape, with
    identical plugin lists shared through a reference count, as two temporary memory stopgaps (G2a
    and G2b, decided by the owner on 2026-11-03), and slice 7b removes both.
17. **Keep the encoded Register as one refcounted binary** (about 9 KB, decoded on replay).
    Rejected for the same reasons. Smaller, but still per-agent state and a credential.
18. **Persist the verbatim RegisterRequest at the server.** Rejected. It would put the enrollment
    token, CSR and attestation at rest as a plain column (ADR-0010 forbids secrets as plain
    columns), and it is opaque to the queries the record will serve. The store keeps the derived
    facts only.
19. **Reattach by asking the agent to re-register** (always, not only as a fallback), through
    `__resync__` or a forced disconnect.
    - `__resync__` cannot reach an agent whose session is not yet installed (D14).
    - A forced disconnect of 100k agents after every server restart costs 100k TLS handshakes and
      full enrollment paths, where a primary-key read suffices. It would also spend ADR-0074 D14's
      reconnect budget on every server restart.
    - Kept only as the `NO_RECORD` fallback.
20. **Full state set on digest change** (ADR-0016's hash-skip shape for tags): every beat carries
    the interval tags and the state digest; the full state set rides only on a beat whose digest
    changed, and the server replaces its map whenever a full set verifies. Not chosen yet; the
    owner decides after slice 2's measurement (open point 22). The gateway saving is the same
    either way, because it comes from the opaque `bytes` (D2), not from deltas. What it removes:
    `base_digest`, `removed`, the acknowledged-base ownership (D2, D8), and D3 step 6's
    merge branches and their reorder hazard. What it keeps: the class split, the digest, and
    `__resync__.tags`, because a coalesced or lost full set is followed by digest-only beats
    the server cannot repair alone. Fleet bandwidth into the server at 100,000 agents (3,333
    beats/s), with today's full map about 4 KB (about 3.8 KB of it state), about 0.25 KB of
    interval tags, digest and framing per beat, a delta of about 0.2 KB, and `f` the share of
    beats on which any state tag changed:

    | `f` | today | full on change | deltas |
    |---|---|---|---|
    | 0.01 | 13.3 MB/s | 0.96 MB/s | 0.84 MB/s |
    | 0.1 | 13.3 MB/s | 2.1 MB/s | 0.90 MB/s |
    | 0.5 | 13.3 MB/s | 7.2 MB/s | 1.2 MB/s |

    The figures are arithmetic, not measured. `f` is what `yuzu_agent_heartbeat_would_be_delta_bytes`
    and `yuzu_agent_heartbeat_tag_upserts` (D13, slice 2) measure; at an `f` near 0.01 the two are
    within about 15 % and the simpler shape wins. Slice 3 (proto) waits on that decision, so the shape is chosen once.

## Consequences

### Upgrade (breaking)

`docs/user-manual/upgrading.md` gains: "⚠️ Breaking: the heartbeat carries status-tag changes and a
topology digest; fleet topology moved to its own RPC; upgrade server, gateways and agents together".
It should say:
- for slice 11 (ADR-0074 wave 2): the server goes first, and the server and gateways move in one
  maintenance window in which gateway agents are unreachable: a wave-2 server refuses the upstream
  calls of a gateway older than wave 2 (D16 *old gateways*; ADR-0074 must give the server that
  distinction; until it does, slice 11 cannot ship; the refusals are counted on
  `yuzu_server_gateway_refused_total{reason="pre_wave2"}`), so an old gateway never carries old agents'
  envelope-less state to a server that would count it `bad_signature`, and the window is an
  outage for gateway agents, not a mixed state. Gateway agents then cross the clean break
  (re-enrolment on the new port), so the mixed state exists only for direct-connected agents, which ADR-0074 leaves open: an old direct agent against a wave-2 server sends no
  envelope, which is counted `unsigned` and withheld (counted, not alerted:
  `yuzu_server_agents_state_unsigned` is the straggler count, and Guardian policy changes stay
  paused until it and `yuzu_server_agents_tags_absent` are both 0); a wave-2 agent against an
  older server sends only the envelope, which that server does not read, so its state is
  `absent`. `YuzuStateSignatureRefused` is not a rollout signal: it does not count `unsigned`.
  Slice 11 ships in no release tag before ADR-0074 defines the re-bind after a certificate renewal
  (D16, *key*);
- the order: server, then gateways, then agents. The server and gateways move in one maintenance
  window; the agents follow in short stages, and Guardian policy changes are paused until the last
  stage is done;
- from slice 11, by delivery path: an un-upgraded direct agent keeps connecting and executing
  commands but contributes no state (`unsigned`); an un-upgraded gateway agent is unreachable from
  the gateway move until it is upgraded and re-enrolled on ADR-0074's new port, which needs its
  enrolment credential, the firewall rule for the new port, and the binary delivered by a means
  that does not depend on the gateway (ADR-0074 wave 2 must state that means; slice 11 cannot ship
  until it does). Before slice 11, un-upgraded agents keep connecting and executing commands, but
  contribute **no** status tags and no topology until upgraded (absent from fleet gauges, DEX performance, `/network`, Spark and Guardian
  health, and `/viz`). This lasts for the whole agent rollout, not one window. Alerts computed from
  the fleet gauges go silent for those agents rather than fire, and the Guardian generation re-push
  does not reach them. Their heartbeats are counted `absent` on `yuzu_server_heartbeat_tags_total`
  (from slice 11 a direct agent older than slice 11 is counted `unsigned`, D16);
  they are sent no `__resync__` and do not move the divergence alert;
- how to verify the rollout and find stragglers: `yuzu_server_agents_tags_absent` (D13) and, from
  slice 11, `yuzu_server_agents_state_unsigned` both fall to 0 when the last agent is upgraded
  (`unsigned` stragglers are counted, not alerted: no ticket matches `YuzuAgentsTagsAbsent` for
  them, so they are found through that gauge and MCP `list_agents`), and `YuzuAgentsTagsAbsent` raises a ticket once it has stayed
  above 0 for 24 h (D13), which a rollout staged over more than a day is expected to trigger;
  the rate of `yuzu_server_heartbeat_tags_total{outcome="absent"}` (from slice 11 also
  `outcome="unsigned"`) falls with it; MCP `list_agents`
  lists each connected agent with the version it registered with, which is the straggler list.
  `yuzu_fleet_agents_by_version` cannot list them, because it is built from status tags;
- the new store: the first server start creates the `agent_registration_store` schema (D14), so the
  server's database role needs the same DDL rights every other store's first start needs. Without
  them the store's construction fails and the server refuses to start (ADR-0007/0012), as for any
  store. Where the release's deployment contract permits restoring a database taken before this
  release, that database has no rows in this store: every reattach answers `NO_RECORD` and each
  agent registers once more, as after a lost write. Under a hard-cutover contract (the one
  `docs/user-manual/upgrading.md` states today) no earlier-build database or backup is supported
  at all; a fresh deployment starts with every agent registering fresh;
- rollback, if the release's deployment contract permits one: the reverse order, agents, then
  gateways, then server. A new gateway must never front an old server (it cannot reattach). Status
  tags and topology are dark for each agent whose version does not match the server's until the
  rollback completes, exactly as during the upgrade; across slice 11 a gateway agent on the other
  side of ADR-0074's clean break is unreachable, not dark, until it is re-enrolled to match. The new schema is left in place and unread. A
  release that ships under a hard-cutover deployment contract (the one `upgrading.md` states for the
  Forensics tier) has no in-place upgrade and no return to an earlier build: it is deployed fresh,
  every agent registers fresh, and recovery is rolling forward;
- after a server restart, for 100,000 agents on a replica: each agent's state-derived gauges return
  about two minutes after it reattaches, the last agent's about 3 to 6 minutes after the restart,
  and topology about 8 minutes after the reattach wave (D13), at the configured rates; the
  issuer's measured throughput (slice 10) may make these several times longer;
- the new flags and the gateway key, with defaults, ranges and environment names (*Configuration*):
  `--topology-interval`, `--no-topology`, `--tag-resync-rate`, `--topology-resync-rate`,
  `--reattach-rate`, `upstream_topology_concurrency`, and from slice 11
  `--reattach-challenge-timeout`, `--reattach-challenge-concurrency` and
  `--reattach-connected-wait`;
- `yuzu.uptime_s` is replaced by `yuzu.started_at`;
- the gateway management RPCs `ListAgents`, `GetAgent` and `QueryInventory` stay in the proto,
  deprecated, but the gateway answers them `UNIMPLEMENTED`; use the server's REST or MCP agent views;
- a gateway from before this release does not reattach (it has no `ProxyReattach` client); it
  replays its stored `RegisterRequest` through `ProxyRegister`, which the new server still serves,
  so its agents keep their sessions, at today's replay cost, until the gateway is upgraded (and
  from slice 11 a pre-wave-2 gateway is refused outright, D16 *old gateways*). The new gateway
  cannot replay to an old server: it holds no `RegisterRequest`, and the old server has no
  `ProxyReattach`.

The *Version Compatibility* table's row states minimum agent and gateway versions equal to this
release. Changelog: every implementing PR adds its own fragment, `changelog.d/<PR#>-<slug>.<section>.md`,
as `changelog.d/README.md` requires, in the section that fits what that PR does (`added`,
`changed`, `deprecated`, `removed`, `fixed` or `security`; there is no breaking section). The
breaking wire change (slice 3) goes under `changed` with the bold lead "**Breaking: liveness-only
heartbeat**", naming the deprecated, no-longer-populated fields, the new RPCs, the tag-delta
semantics and the upgrade-together requirement. Deprecations (heartbeat fields 3 and 4, the three
management RPCs) go under `deprecated`; removals (the dispatch fetcher, `yuzu.uptime_s`, the
retired metrics and drop reasons) under `removed`; new flags, RPCs and metrics under `added`.
`CHANGELOG.md` is not edited.

### Configuration

Every new setting, where it lives and how it changes. None is reloaded at run time: each is read at
process start, and a change takes a restart of that process.

| Setting | Process | Default | Range | Environment | Scope |
|---|---|---|---|---|---|
| `--topology-interval` | agent | 60 s | 30-900 s | `YUZU_TOPOLOGY_INTERVAL` | per agent |
| `--no-topology` | agent | off | flag | `YUZU_NO_TOPOLOGY`, read value-aware (`1`, `true`, `yes`, `on`), as `--tls-system-roots` is, because CLI11 binds an environment variable to a flag by presence only (`agents/core/src/main.cpp`) | per agent |
| `--tag-resync-rate` | server | 2000/s | 1-100,000/s | `YUZU_TAG_RESYNC_RATE` | per replica |
| `--topology-resync-rate` | server | 200/s | 1-10,000/s | `YUZU_TOPOLOGY_RESYNC_RATE` | per replica |
| `--reattach-rate` | server | 2000/s | 1-100,000/s | `YUZU_REATTACH_RATE` | per replica |
| `--reattach-challenge-timeout` (slice 11) | server | 30 s | 5-300 s | `YUZU_REATTACH_CHALLENGE_TIMEOUT` | per replica |
| `--reattach-challenge-concurrency` (slice 11) | server | 256 | 1-10,000 | `YUZU_REATTACH_CHALLENGE_CONCURRENCY` | per replica |
| `--reattach-connected-wait` (slice 11) | server | 300 s | 30-3600 s | `YUZU_REATTACH_CONNECTED_WAIT` | per replica; `YuzuReattachChallengeDegraded`'s 360 s literal is re-tuned with it and the timeout |
| `upstream_topology_concurrency` | gateway (`sys.config`, `yuzu_gw` app) | 8 | 1 to the regulator's maximum, as `upstream_inventory_concurrency` | none: gateway pool sizes are `sys.config` keys | per gateway |

- **Per replica, not fleet-wide.** The three server rates are token buckets on each replica. A fleet
  of R replicas issues up to R times each rate in total, against one Postgres. The pool-pressure
  figure in D8 is per replica.
- **The gateway pool.** `upstream_topology_concurrency` is a new pool, `topology`, in
  `yuzu_gw_upstream_regulator.erl`, read when the regulator starts, as the other pool sizes are. It
  has **no wait queue**: a report that finds every permit held fails `UNAVAILABLE` at once (D7, no
  buffering), because a queued report would hold up to 2 MiB of gateway memory while it waited.
- **No fleet-wide topology off switch.** `--no-topology` is set per agent. Nothing on the server or
  the gateway stops topology for the whole fleet: `--viz-disable` refuses the viz endpoints but not
  ingestion, and a plugin kill switch does not reach the pump, which runs `echo.fleet_snapshot`
  through the agent's `LocalDispatcher`, not through a server dispatch. Whether one is needed is
  open point 16.
- **Where they are documented:** the agent flags in `docs/user-manual/device-management.md`
  ("Agent CLI Flags"), the server flags in `docs/user-manual/server-admin.md`, the gateway key in
  `docs/user-manual/gateway.md` and the shipped `sys.config` files.

### Operator-visible behaviour after a server restart

Gathered here from D3, D8, D13 and D14, for 100,000 agents on one replica:
- agents keep their connections; the gateway reattaches them by ids in about 50 s to 3.5 min,
  depending on the number of gateways (D14). A command to an agent that has not reattached yet
  finds no session on the replica and is refused, as after a restart today;
- state-derived fleet gauges are absent, not zero, for each agent until its full set lands, about
  two minutes after its reattach; the last is back about 3 to 6 minutes after the restart. Interval
  gauges (`/dex` performance, `/network`) are back on each agent's first heartbeat (D13);
- `/viz` shows each host `offline` (or omits it, if it is not in the durable roster) until its
  reattach lands, then `awaiting_report` until its body lands, about 8 minutes after the reattach
  wave (D6, D8);
- Guardian generation reconcile and the Echo corruption sink skip each agent until its state map is
  back (D3);
- the reattach and resync counters move, and `yuzu_server_resync_pending` rises and drains; no alert
  fires on an expected drain (D13).

### Gateway memory

Idle connections stop receiving:
- a 50-800 KB body every 30 s;
- a ~97-tag map every 30 s.

A quiet host sends six interval tags, a digest and about 50 bytes of topology digest each beat, one
body per 12-18 min, and changes.

Expectation, to be measured rather than claimed:
- the binary term falls as in the no-snapshot runs (TLS 475 to about 38 KiB);
- the tag-decode heap term (about 310 KiB TLS) shrinks in proportion to bytes decoded per beat;
- the per-session buffer entry shrinks (it holds an opaque binary, not a decoded tag map);
- **live state falls by the retained Register (D14).** In the ledger that is about 87 KB per agent
  of 131.8 KiB (the two registration rows, `agent_info`, and the plugin-name lists). The plugin-count
  dependence goes with it.

**No per-agent gateway state is added, and about two thirds of today's per-agent live state is
removed.** The gateway decodes fewer fields per heartbeat than today.

**This alone does not meet ADR-0074 D14's 64 KiB check.** With the Register gone, the ledger's
remaining live state is about 45 KiB of BEAM terms:
- OTP ssl, about 19 KiB;
- the Cowboy connection, about 9 KiB;
- the relay, the inet port and buffer, and the index rows.

The check is all-in, so the kernel's per-connection memory and allocator slack count on top of that.
Closing the rest is ADR-0074's work. kTLS at the agent edge (its D8) shrinks the ssl term; its
memory measures reclaim garbage and allocator slack, which counts in an all-in check but is not
live state; the other live terms have no named measure yet (D16). This ADR is a precondition for
that work, because without it the payload terms dominate any measurement.

**Bandwidth.** At 10k agents and 150 KB bodies, topology falls from about 50 MB/s to about 1.7 MB/s
plus churn. The churn term is not bounded here: the digest covers every process and every live
connection, ports included, so a host with ordinary churn (short-lived processes, ephemeral
ports) may change digest on most pump runs and send a `CHANGED` body almost every interval, and
nothing caps `CHANGED` frequency per agent. The saving over today's push, and D8's body-ingest
sizing, therefore rest on an assumed low change rate. Slice 2 measures the fraction of pump runs
whose digest changes on the rig; if it is high, a minimum interval between `CHANGED` reports, or
leaving ephemeral-port connections out of the digest, is a follow-up change to this ADR. Tags fall from about 4 KB to a few hundred bytes per beat.

### Server stores

**`AgentHealthStore`** (`server/core/src/agent_registry.{hpp,cpp}`):
- `apply()` with interval and state maps and per-agent sync state;
- `perf_snapshot` and `net_snapshot` read the interval map;
- `recompute_metrics` reads both;
- the per-heartbeat hooks (corruption sink, Guardian reconcile) run on the merged view after
  `apply` (D3);
- the 90 s prune is unchanged.

**`FleetTopologyStore`** (`server/core/src/fleet_topology_store.{hpp,cpp}`):
- the D6 slot fields, every duration on `steady_clock` (D6);
- `push_snapshot(raw, digest, reason)`;
- `confirm()`;
- `mark_disconnected` replaces `evict_pushed`;
- `stale_reason`;
- age rebasing;
- the `Fetcher` seam is removed;
- the `kPushedMapHardCap` victim order: retained `disconnected` slots first, then the oldest
  `confirmed_at` (D6);
- the no-slot entries (D6).

Both stores stay in-memory and per-replica. That rests on one precondition, stated so it is not
assumed.

**All heartbeats of one agent session reach one server replica for the life of a gateway upstream
connection** (connection-level affinity). Today a gateway has one upstream (`upstream_addr` in
`gateway/config/sys.config`) over one HTTP/2 connection, so the precondition holds when that
connection terminates on one replica. ADR-0074 lists several upstream servers per gateway as open
work (#5647 to #5651); this precondition binds that work.
- **Per-RPC balancing of `GatewayUpstream` is unsupported.** A load balancer that spreads one
  connection's RPCs across replicas leaves each replica a partial delta base, and most agents are
  `diverged` or `no_base` on most heartbeats, resyncing without end.
- **An upstream reconnect that lands on another replica is a replica change.** It costs one tag
  resync per agent the gateway holds, and one topology resync per agent with no slot there, at the
  rates in D8.
- **Runbook symptom.** A `diverged` plus `no_base` share near 100 % of heartbeats, sustained, while
  the gateway's coalescing rate is near zero, means per-RPC balancing in front of the server. The
  divergence alert's runbook (D13) names it.

Under the precondition, HA is no worse than today: a replica that lacks a base or a body asks for
it, rate-limited. It is not cleaner: a replica change costs a resync wave. A shared or
per-session-sticky delta base, which per-RPC balancing would need, is not decided here (open
point 14).

**Server capacity.** The capacity statements in *Gateway memory* cover the gateway. On the server,
per replica, for N agents whose heartbeats reach it (estimates, unmeasured; slice 10 measures them):
- **The delta base.** One state map per agent (about 97 keys, about 4 KB of keys and values, as
  today's map), plus a 35-byte digest, a version counter and the rejection count and backoff. It
  replaces today's map rather than adding to it. The payload is about 0.4 GB at N = 100,000, a
  lower bound: with `std::unordered_map` node, hash and `std::string` overhead (about 100-150 B per
  entry, about 1-1.5 GB at 100,000 agents × 97 entries on its own) it is more likely 1.4-1.9 GB in
  total, about the same as today's map, which holds the same entries in the same container.
- **Topology slots.** Unchanged in kind: each holds the parsed body, bounded by
  `kPushedMapHardCap` (100,000). Retained `disconnected` slots count against the same cap for their
  300 s. The no-slot entries and the per-slot D6 fields are tens of bytes each.
- **The resync pending set.** At most two entries per agent (`tags`, `topology`), a few dozen bytes
  each.
- **`agent_registration_store`.** One `registrations` row per agent that has registered (identity
  columns plus the scopable tags, typically well under 1 KB), so on the order of 100 MB at 100,000
  agents including indexes; plus one `plugin_sets` row per distinct agent build, about 25 KB each
  for a 69-plugin build. It grows with enrolled agents, not with time (D14, *Lifecycle and
  retention*).

### Consumers

- **DEX performance and `/network`:** unchanged semantics. They read interval tags, which are still
  sent and replaced every beat. `network.md`'s interval-delta and absent-not-zero statements stay
  true.
- **After a gateway upstream outage:** after an outage under 90 s, agents whose state tags changed
  during it diverge once (keep-newest coalescing); after a longer one, every agent is `no_base`
  once. Both are resynced at the configured rate (D4).
- **Guardian:**
  - generation reconcile still fires every heartbeat, from the merged view;
  - its `yuzu.guardian_*` fleet gauges are unchanged once synced;
  - a diverged agent shows its last verified values until its full set lands: normally within two
    heartbeats plus any rate-limit wait (D3, D8). An agent rejected three times in a row shows none
    (D3).
- **Spark:** the ABSENT posture travels as explicit removals.
- **Fleet gauges:** unchanged values in steady state. After a server restart they are briefly absent
  for `no_base` agents (D13).
- **Viz:**
  - a non-stale host's topology is at most one jittered pump interval (1.2 × the base) plus 10 s
    behind, plus the 60 s render cache;
  - `stale` is true exactly when `stale_reason` is not null (D6);
  - a machine's `ts` keeps its meaning, the time the agent built the body, and stops being a
    freshness signal: a quiet host's `ts` can be up to 18 min old while it is fresh. Freshness is
    `stale` and `stale_reason`. An `offline` placeholder keeps `ts = 0`;
  - **`fresh`.** REST `?fresh=1` and MCP `fresh=true` drop the 60 s render cache and rebuild from
    the slots the store already holds. With the dispatch fetcher removed (D10) they never contact
    an agent. The `viz.fleet_topology.invalidate` audit verb keeps its name and now records only
    that rebuild. The MCP parameter's description changes from "Force a live re-fetch" to "Rebuild
    from the latest reported bodies, bypassing the shared 60 s render cache", and the REST and
    OpenAPI descriptions and the audit-log row change with it.
- **MCP tools:** `get_fleet_topology` and `get_host_topology` gain `stale_reason` in their typed
  output schema (A5), with updated descriptions. It is declared as a closed JSON-schema `enum` of
  the eight D6 values plus `null`, in both MCP output schemas and in the OpenAPI schemas of both REST
  twins, `/api/v1/viz/fleet/topology` and `/api/v1/viz/host/{id}/topology`. A new value is a schema
  change, never a free string.
- **`get_host_topology` and its REST twin** slice one machine from the same snapshot, so they carry
  the same `stale` and `stale_reason`. A connected agent with no slot (`not_reported`,
  `awaiting_report`, `report_rejected`) and a retained `disconnected` slot are found. Not-found
  (MCP `kInvalidParams` "host not found", REST 404) means the agent has neither a slot nor a
  connected session on this replica. The host call does not merge the durable offline roster,
  unchanged from today, so an `offline` host is not-found there.

### Security

- **Assurance claims must not precede slice 11.** Before slice 11 ships, no questionnaire,
  whitepaper or architecture overview may claim integrity for gateway-relayed status tags or
  topology, and ADR-0074's Conflict 1 route-claim risk stays open. After it ships, the claim is
  bounded: a gateway's alteration of agent state is detected and rejected, but a gateway still
  sees and can withhold content, can drop heartbeats (liveness is unsigned), and the direct port
  is not challenge-gated; the key re-bind after renewal must also exist (D16).

- **Enrollment tokens are no longer retained by the gateway.** Today each connected agent's token
  is held twice in ETS for the whole session, only for replay, and once more in the pending row
  until Subscribe. A token still transits the gateway while a Register is decoded and forwarded;
  the accurate claim is "not retained", not "never in gateway memory".
- **Reattach is a new gateway-upstream RPC.** It gets a peer-guard override, an `rpc` label
  (`proxy_reattach`, D13) and a
  test row.
- **Its authority is unchanged and cannot enrol** (D14). It rests on the gateway's peer
  authorization and the same enrolled-status read as the ProxyRegister fast path; the shared adopt
  CAS fences supersession but proves no session possession. From ADR-0074 wave 2 the server
  challenges every reattached session and publishes no route until the agent's signature verifies
  (D14, decided 2026-10-30); until then it carries ADR-0074 Conflict 1's route-claim risk.
- **`AgentRegistrationStore` holds no secret** (ADR-0010).
- **Heartbeat state content and the topology body are signed by the agent from ADR-0074 wave 2**
  (D16, decided 2026-10-30), and the server rejects altered content. Until wave 2 they are unsigned;
  D16 states what a compromised gateway can do with that, and it is not covered by ADR-0074's
  liveness-only acceptance.
- **Quarantine containment is unchanged in its rules, but its exempt channels change:**
  - a reattach installs a session exactly as a replay-adopt does, so the heartbeat-driven
    reconnect reconciler (#3425) applies;
  - no quarantine-store read is added to the reattach path, matching the rule for `Register`;
  - `__resync__` is a `SystemReservedPush` (`dispatch_confined_arms.hpp`), so, like `__sync__.now`,
    it reaches a contained device. It only arms a full-tag heartbeat or a topology report; no code
    runs. It is counted on `yuzu_server_system_reserved_push_total` under its own capability label,
    and not audited, as the other pushes are, one label per action. The `echo.fleet_snapshot` push is no longer sent
    (D10);
  - from slice 11, `session_challenge` (`__session__.challenge`) is a `SystemReservedPush` too and
    reaches a contained device the same way; its passage past the containment gate comes from
    that bypass, not from the protective predicate, which exempts it only from enablement gates.
    It carries a nonce to sign; no code runs. `docs/user-manual/security-hardening.md`'s list of channels that reach a contained
    device changes with it.

### Privacy

The process user and redacted cmdline cross the gateway on change and roughly every 15 min, instead
of every ~30 s. The content is unchanged.

### Tests

**Shared function:**
- the `status_tag_digest` canonical form, including empty-set and ordering cases;
- the class table's completeness: every key the agent core can emit is listed.

**Agent:**
- delta computation, including removals, base-only-on-ack, and full-on-Register and full-on-resync;
- the tag caps applied before the diff and the digest: an oversize or invalid-UTF-8 key is dropped
  and counted, the digest covers only what is sent, and a capped set passes the server's checks;
- the `__resync__` decision function, dedup claim, and terminal recorded before the write; the
  handler only arms and wakes (SUCCESS means armed), and answers FAILURE with no topology sender or
  an unknown action;
- after `__resync__.tags`, every heartbeat is full until two full heartbeats are acknowledged, and a
  coalesced first full heartbeat does not end the repetition;
- the topology send rules, with an injected RNG for jitter bounds, never timing: pending reasons
  coalesce into one send with the highest reason; nothing is sent before the first body or with an
  empty digest;
- topology sender teardown: a disconnect or `stop()` during each wait (a reason delay, the floor, a
  back-off) and during an in-flight `ReportTopology` against a server that never answers joins the
  sender within one sleep slice plus the cancel, both from the per-connection teardown and from
  `quiesce_run_workers()`;
- the pump record is published and read whole: a reader racing a publish sees one run's body,
  digest, `last_pump_at` and outcome, never a mix.

**Server:**
- `ReportTopology`, `ProxyTopology` and `ProxyReattach` each refuse an on-behalf-of request before
  any side effect (`onbehalf::enforce` first); direct `ReportTopology` refuses a revoked peer
  (`reject_revoked_peer`, label `report_topology`);
- `ProxyReattach`: adopt via the shared decision (one function, called by both RPCs); every refusal;
  fail-closed on a degraded record read; never installs from partial facts; the rate limit;
  a record written by a different session (a failed upsert, a cross-replica race, a restored
  backup) answers `NO_RECORD`; a body and metadata session-id mismatch answers `MALFORMED_SESSION`;
  a stored `service` scopable tag is dropped on install; a stored `tar` plugin sets
  `legacy_echo_wire_name` as at registration;
  a refusal before the adopt step leaves the route directory untouched; a successful reattach
  fires no `agent.registered` event; each outcome moves `yuzu_server_agent_reattach_total`, and
  the two caller-attributable refusals (`NOT_ENROLLED`, `MALFORMED_SESSION`) write an
  `agent.reattach` audit row, and `SUPERSEDED`, `NO_RECORD`, `DEGRADED` and `RATE_LIMITED` write
  none;
- `AgentRegistrationStore` under the ADR-0012 test conventions (`YUZU_REQUIRE_PG_DB`): upsert, plugin
  interning, the decommission cascade (including the `kCascadeStoreCount` bump), DB-authored
  timestamps;
- the `apply` outcomes (synced, full, diverged, no_base, rejected, absent, unverifiable), and the
  moved tag caps; a wrong-class key and a key in both `upsert` and `removed` are rejected; a
  rejected or absent heartbeat clears the interval map; a full set that fails its own digest is
  rejected; a delta whose `base_digest` differs is diverged unless its `state_digest` already
  matches (duplicate, synced); an empty delta is synced without a hash; three consecutive rejections
  withhold the state map; the per-agent backoff after `rejected`;
- the `v1` golden vectors, read by both the agent and server suites;
- the Register-side consumer: Register and ProxyRegister apply `status_tags_pb` as a full payload,
  and a rejected one leaves the agent `no_base` without failing the registration;
- keep-newest loss producing `diverged` and then `__resync__.tags`;
- the `__resync__-` exec-tracker skip, and fresh ids per issuance;
- a kill-switched `__resync__` counted `send_failed`;
- heartbeat ingestion only marks a resync: no Postgres call and no send on the BatchHeartbeat path;
  the issuer ends a pass at the first failed record write and leaves the rest `deferred`; a mark for
  an agent with no installed session is dropped from the set, never `deferred` or `send_failed`; a `__resync__` reply
  writes no `ResponseStore` row and makes no provenance lookup;
- the catalogue pair's system-only refusal at operator surfaces;
- hooks firing on unchanged-tag heartbeats (generation reconcile, corruption sink);
- interval replace semantics (a missing net tag disappears);
- the D6 confirm, mismatch, grace, `stale_reason`, retain-on-disconnect, re-claim and conflict
  cases;
- on both the direct and the gateway path, a superseded session's late close does not mark the
  current session's slot `disconnected` or release its IP claims;
- the resync pending set: a departed agent's mark leaves the set and does not hold
  `YuzuVizTopologyResyncBacklog`'s first branch true; a mark whose condition cleared is not sent;
- `stale_reason` precedence: each pair of simultaneous conditions renders the earlier value; a live
  agent with a late report reads `body_pending`, not `agent_silent`; an offline host past 300 s
  reads `offline` and a `--no-topology` agent `not_reported`; a slotted agent with a pending
  rejected digest reads `report_rejected`, not `body_pending`; every reporting agent after a
  restart reads `offline` (or is absent if it is not in the durable roster) until its reattach
  lands, then `awaiting_report` until its body lands; the schema enum matches the C++ enum;
- a re-claim conflict queues `topology.push.rejected` with `reason=reclaim_conflict`, which the
  issuer writes; a failed write stays queued and is counted `deferred`; a stop drains the queue; re-claim and push share one claim function; a `PARSE`, `DIGEST_MISMATCH`, `OVERSIZE`
  or `UNKNOWN_SESSION` rejection writes no audit row and moves the rejection counter (from wave 2,
  the first `BAD_SIGNATURE` per session is the exception: it writes `agent.state.bad_signature`,
  D16);
- an accepted report sets `confirmed_at` and claims its IPs; the owner-live test reads
  `confirmed_at`, so a quiet, confirmed owner keeps its IPs past 300 s without a new body;
- at the cap, a `disconnected` slot is evicted before any connected one, and a quiet confirmed host
  is never the victim while a less recently confirmed one exists;
- age rebasing touches only rows carrying `last_seen_seconds_ago`; a live row renders age 0 however
  old the body is;
- `fresh` rebuilds from stored slots and dispatches nothing;
- a wall-clock step of an hour in either direction changes no `stale_reason`, no IP claim and no
  retention outcome (an injected `steady_clock` and wall clock that move independently);
- the no-slot grace (a normal start sends one body, no RESYNC), and no resync while a rejected
  report's digest is unchanged;
- `pump_stuck` derived from `pump_interval_s` at 30, 60, 300 and 900 s: a healthy pump at each
  interval never reads `pump_stuck`, a stopped one does after `T`, a `FAILED` outcome held past `T`
  does, a busy pump whose digest changes every run does not, and `pump_interval_s = 0` never
  evaluates the row;
- resync rate limits.

**Gateway eunit:**
- a heartbeat's `status_tags_pb` and `topology` pass through byte-identical;
- keep-newest replaces the whole entry;
- `heartbeat_invalid` still counts an unkeyable session id and an encoder-raise drop, and a
  heartbeat with an arbitrary-byte `TopologyDigest.digest` encodes;
- no gateway code path reads either field (a lexical test, like the existing peer-guard
  registration gate);
- no RegisterRequest is retained (registry row, owner-sessions row, owner state, and the
  `yuzu_gw_pending` row, which holds no `register_req` or `agent_info`). A size test on the
  per-agent rows is part of the harness;
- replay sends `ProxyReattach` with exactly the three fields, and `observed_peer` is the raw
  origin (empty when unobserved), never the `unknown` display substitute;
- every row of D14's outcome table: `NO_RECORD`, `NOT_ENROLLED`, `SUPERSEDED` and
  `MALFORMED_SESSION` close the agent's stream; `DEGRADED` and `RATE_LIMITED` keep it and requeue
  after `retry_after_ms`; each is classified for the breaker as the table says;
- owner restart restores from ids;
- the management service serves only `SendCommand` and `WatchEvents` (the three deprecated RPCs
  answer UNIMPLEMENTED);
- `ProxyTopology` admission, permit pool, cap, no buffering and peer-guard row; the per-route cap
  refuses a 2 MiB + 1 byte message at its header on a listener whose own limit is 4 MiB, and other
  routes keep the listener limit;
- collect-after-64 KiB;
- the gateway tests that assert `yuzu.uptime_s` are updated.

**Elsewhere:**
- `buf breaking` passes with no exemption (nothing is subtracted; fields 3 and 4 and the three
  management RPCs remain, deprecated);
- a lexical test that no non-generated source reads or writes heartbeat fields 3 or 4 (D3);
- a UAT rig check that a quiet agent stays synced and non-stale for 30 min with one or two bodies
  sent;
- **Chaos.** Each scenario below is owned by the slice that introduces the behaviour it tests, and
  slice 10 records every result with the measured figures. Each asserts a number the ADR states:
  - **S1, server restart storm** (5,000 and 10,000 agents; slices 6 and 7b): no agent reconnects
    except `NO_RECORD`; `BatchHeartbeat` p99 stays under 2 s; the gateway retries no heartbeat batch
    on a timeout; the breaker does not trip; tags and topology converge within the D13 figures for
    that N, recomputed from the issuer's measured throughput and, for gateway agents, the measured
    forward duration (D8), and slice 10 records both;
  - **S2, S1 with Postgres degraded** (300 ms added latency, pool saturated; slice 6): heartbeat
    ingestion is unaffected, resyncs are `deferred` and drain once the pool recovers, and a reattach
    whose read fails answers `DEGRADED` without closing a stream; `DEGRADED` reattach attempts per
    second stay at or below min(held sessions / 2.5 s, `--reattach-rate`), the full-jitter mean;
  - **S1 and S2 again with slice 11** (signed state, the post-reattach challenge and inline
    verification on): the same assertions (`BatchHeartbeat` p99 under 2 s, no heartbeat batch
    retried, the breaker closed), plus `yuzu_server_reattach_challenge_total` at 0 for both
    `expired` and `send_failed` for honest agents with a healthy management plane, no agent
    reattaching more than once per restart, the pending gauge at most min(`--reattach-rate` ×
    (`--reattach-connected-wait` + expiry), held sessions) and draining to 0, the measured
    challenge start rate and round trip, no session torn down on a degraded revocation read, and the
    gateway-restart case converging tags through the per-registration resync;
  - **S3, two replicas behind per-RPC balancing** (slices 4 and 6): asserts the connection-affinity
    precondition (*Server stores*) by showing the documented symptom, a `diverged` plus `no_base`
    share near 100 %, and that connection-level balancing converges;
  - **S4, upstream blackhole of 60 s and of 120 s with tag churn** (slice 7): under 90 s only the
    agents whose tags changed diverge, once; over 90 s every agent is `no_base` once; both converge
    at the D8 rates, and the gateway buffer stays inside its byte cap;
  - **S5, server wall-clock step of ±10 min** (slice 8): no `stale_reason`, IP claim or retention
    outcome changes (D6, `steady_clock`);
  - **S1 with the gateway management port blackholed** (slice 6): the issuer's gateway forwarder
    threads stay within their bound, the gateway router's in-flight fan-out returns to zero within
    about 10 s of the forwards ending, command and containment forwarding are still served, marks
    above the in-flight bound are `deferred`, and agents behind a second, healthy gateway converge
    at the D8 rates during the blackhole;
  - **S2 with re-claim conflicts** (slice 8), including a stop with rows still queued (each is
    written or counted `dropped`): a gateway restart with IP churn among retained slots
    under a degraded pool leaves `BatchHeartbeat` under its timeout, with the audit rows written
    off the heartbeat path; and a backlog of thousands of rows under 300 ms added latency keeps
    resync passes running (about one pass per 1 s of audit writing) and a stop mid-drain
    finishes inside the issuer's shutdown bound;
  - **S6, retain-on-disconnect IP conflict** (slice 8): a gateway restart during which another
    agent claims one of a retained slot's IPs writes `topology.push.rejected` with
    `reason=reclaim_conflict`, drops the slot and requests topology (D6).
- the idle-memory harness rerun with ADR-0074 D14's method (OS anonymous memory plus kernel, after
  settling, TLS on) at 5,000 and 10,000 agents, as the recorded before/after.

### Routed concerns and agents this touches

- **Network quality** (`docs/user-manual/network.md`): `security-guardian` and `docs-writer`. The
  `yuzu.net_*` heartbeat block's wire envelope changes, and its interval semantics and `kNetTag*`
  pins must be shown unchanged.
- **Guardian / Guaranteed State and DEX** (the `__observation__` / `kDexCohortFloor` row):
  `security-guardian` and `docs-writer`, for the `yuzu.guardian_*` and `yuzu.dex_*` / `yuzu.perf_*`
  carriage and the reconcile hook.
- **Spark detection layer:** `security-guardian` and `cpp-safety`, for the Spark fleet-tag emit
  site and its ABSENT posture.
- **Fleet visualization** (`docs/fleet-viz-invariants.md`): `security-guardian` and `docs-writer`.
  The push-ingestion invariants are rewritten. The trust boundary, shared parser, IP-spoof and audit
  invariants are preserved.
- **Gateway-upstream peer authorization:** `security-guardian`, `cpp-safety`, `architect` and
  `docs-writer`, for the `ProxyTopology` and `ProxyReattach` overrides.
- **`common/include/` firewall (#2549):** `architect` and `security-guardian`, for the two new pure
  headers (no I/O; no CLAUDE.md annotation change needed).
- **Durable agent command idempotency** (`docs/command-dedup.md`): `cpp-safety` and `architect`, for
  the new `__resync__` reserved dispatch (dedup-claimed, terminal before write).
- **Executions-history ladder:** the `__resync__-` skip in `notify_exec_tracker`.
- **Dispatch-caller approval provenance / ExecuteGate:** `security-guardian` and `cpp-safety`, for
  the two `system_reserved` rows in `core_dispatch_capabilities.hpp`, and confirmation that the
  new `DispatchCaller{.system = true}` construction adds no `approval_provenance` stamping site.
- **Prometheus metrics and alert rules** (`docs/observability-conventions.md`): `sre` and
  `architect`.
- **Echo plugin** (formerly TAR; the TAR dashboard routed row; `echo_fleet_snapshot`, schema minor 2
  to 3): `architect`, `plugin-developer`.
- **Erlang gateway:** `gateway-erlang`, for the gpb regen, keep-newest opacity, moving the tag
  checks out, replay-as-reattach, the owner-restart path, and the management-RPC retirement.
- **Server storage substrate (Postgres):** `architect` and `sre`, for the born-on-PG
  `AgentRegistrationStore` (ADR-0012 contract, playbook, a migration-ladder row) and the
  decommission cascade.
- **Authentication and enrollment:** `security-guardian`. The `ProxyReattach` enrollment gate must
  stay equivalent to the ProxyRegister fast path, and the token is no longer retained in gateway
  memory (it still transits the gateway during Register).
- **HA WS-4 route adoption** (ADR-2002, `gateway_route_store.hpp` FORWARD NOTE): `security-guardian`
  and `cpp-safety`. The adopt decision is extracted into one function shared by ProxyRegister and
  ProxyReattach.
- **PKI / gateway management plane** (the rows naming `yuzu_gw_mgmt_service.erl`):
  `security-guardian` and `gateway-erlang`, for retiring three RPCs on the `:50063` management
  surface (deprecated, answering `UNIMPLEMENTED`). Its peer check and `SendCommand`/`WatchEvents` are
  unchanged.
- **Device quarantine / containment:** `security-guardian`, to confirm the reattach path adds no
  synchronous quarantine read and keeps the reconnect reconciler semantics.
- **All C++:** `cpp-expert` and `cpp-safety`.
- **Proto and cross-module shape:** `architect`.

### Docs to update in the implementing PRs

- `docs/fleet-viz-invariants.md`: push-ingestion section and the Metrics fetch-histogram bullet,
  including the UP-5 "Eviction on disconnect" bullet, amended: claims are still released on close,
  the slot is retained for 300 s.
- `docs/user-manual/network.md`: the carriage note; the semantics are unchanged.
- `docs/user-manual/gateway.md`: the heartbeat batching text (about l.199-227), including that
  `heartbeat_batch_interval_ms` must stay well below the heartbeat interval (D4); registration replay
  becomes reattach; the live management RPCs are `SendCommand` and `WatchEvents`, the other three
  deprecated and `UNIMPLEMENTED`; the new `upstream_topology_concurrency` key and its `topology`
  pool (*Configuration*).
- `docs/user-manual/metrics.md`: every new family and its closed label set (D13); the retired
  `yuzu_viz_topology_fetch_duration_seconds` and `yuzu_viz_agent_dispatch_timeout_total` rows and
  their example alerts removed; the new meaning of the kept cache and refill families and of
  `yuzu_viz_topology_request_seconds` (no 5 s fetcher deadline); the runbook section for each alert
  in D13; the peer-guard `rpc` set grown to seven (`proxy_topology`,
  `proxy_reattach`) and the denied-series count from 40 to 56.
- `docs/observability-conventions.md`: the heartbeat-buffer drop reasons (about l.109), plus the new
  families, and the peer-guard RPC inventory (five to seven RPCs, 40 to 56 series).
- `docs/user-manual/server-admin.md`: the three server flags (`--tag-resync-rate`,
  `--topology-resync-rate`, `--reattach-rate`) with their defaults, ranges, environment names and
  per-replica scope (*Configuration*); and "Gateway upstream peer authorization", whose list of
  "the five gateway-upstream RPCs" becomes seven.
- `docs/user-manual/device-management.md` "Agent CLI Flags": `--topology-interval` and
  `--no-topology` with their environment names (*Configuration*).
- `docs/executions-history-ladder.md` "Non-tracked correlation-id prefixes": the `__resync__-`
  prefix, skipped by `notify_exec_tracker` like `polchk-` and `preflight-` (D8).
- `docs/user-manual/security-hardening.md`: "Command Replay Protection" (`__resync__` is a second
  dedup-claimed reserved name); the quarantine section's server-internal pushes that reach a
  contained device (`__resync__` added, `echo.fleet_snapshot` no longer sent; *Security*); and
  from slice 11, the signed state content and the post-reattach challenge (D14, D16), and in
  the quarantine section that an unverified reattached session receives no containment push
  until its challenge verifies, after which the stored containment is re-applied, and that the
  protective set gains `__session__.challenge`, which no kill switch holds back, and that it is
  a channel reaching a contained device (*Security*).
- From slice 11: the customer-assurance set (the security whitepaper, the architecture overview,
  the questionnaire answers on the integrity of agent-reported state, and the shared-responsibility
  matrix), in the wording and limits *Security* gives; `docs/user-manual/gateway.md`
  troubleshooting for the pre-wave-2 refusal; `docs/user-manual/audit-log.md` also for
  `gateway.upstream.refused`.
- From slice 11: `docs/user-manual/metrics.md` (the `bad_signature`, `unsigned`, `replayed` and
  `unverified_session` outcomes, the reattach-challenge counter and gauges,
  `yuzu_server_agents_state_unsigned`, `yuzu_server_reattach_challenge_extra_answer_total` and
  `yuzu_server_reattach_challenge_oldest_pending_seconds`, `yuzu_server_gateway_refused_total`);
  `docs/user-manual/server-admin.md` (the
  three slice-11 flags);
  `docs/user-manual/audit-log.md` (`agent.state.bad_signature`, `agent.reattach.challenge`);
  `docs/fleet-viz-invariants.md` (`BAD_SIGNATURE`, and no body applied before the challenge
  verifies); the gateway proto documentation (the additive envelope fields).
- The Echo plugin: `agents/plugins/echo/README.md` and `docs/echo-dashboard.md` (the
  `fleet_snapshot` action is run by the agent's pump and is no longer dispatched by the server;
  `content_digest` and `schema_minor` 3); the `fleet_snapshot` description in
  `content/definitions/echo.yaml`, which says "the server pulls on demand" and is false after D10;
  and `content/plugin-docs/echo.json`, regenerated by `tools/plugin-doc-gen` (its inputs are
  `content/definitions/echo.yaml`, the capability fragments, the `docs/os-capability-matrix.md`
  block and the README's hand sections, so the README edit above changes it; `echo-dashboard.md`
  is not an input; never hand-edited, per `docs/plugin-readme-standard.md`). `docs/echo-implementer.md` is checked and changed only if it
  describes the snapshot path.
- The shipped gateway configuration: the `notify_pending_max` comment in
  `gateway/config/sys.config.prod` and `deploy/docker/reference-gateway-sys.config` says "a full
  registration replay then makes those agents re-send it", which becomes a reattach; and the new
  `upstream_topology_concurrency` key (*Configuration*).
- `docs/user-manual/rest-api.md` and `docs/user-manual/mcp.md`: `stale_reason` and freshness, `ts`
  as the body's build time, `fresh` as a render-cache rebuild that never contacts an agent, and the
  host call's not-found meaning.
- `docs/user-manual/rest-api.md`, `docs/user-manual/mcp.md` and `docs/mcp-server.md`'s
  `execute_instruction` bullet (slice 11): the retryable `challenge_pending` zero-reach reason,
  the `agents_challenge_pending` count and its `retry_after_ms`.
- `docs/command-dedup.md`: the dedup tags are carried as state; `__resync__` is a second
  dedup-claimed reserved name alongside `__sync__`.
- `docs/user-manual/upgrading.md`.
- `docs/architecture.md`, `docs/capability-map.md` and `docs/erlang-gateway-blueprint.md`: mark
  `ListAgents`, `GetAgent` and `QueryInventory` deprecated and `UNIMPLEMENTED` on the gateway
  management surface (slice 0b's own PR).
- `docs/postgres-migration-ladder.md`: the `AgentRegistrationStore` row.
- `docs/data-architecture.md` and the server-side PostgreSQL data-inventory table in
  `docs/enterprise-readiness-soc2-first-customer.md`: the `agent_registration_store` schema, its
  fields (hostname, os, arch, version, scopable tags, plugin set; no secret) and its retention
  (until decommission).
- The decommission blast-radius lists: `sle_routes.hpp`/`.cpp`, `rest_api_v1.cpp`'s delete block,
  ADR-0024 Decisions 9 and 11, and `docs/user-manual/rest-api.md` (the cascade header's step (d)).
- `docs/auth-architecture.md`: the gateway no longer holds enrollment tokens; reattach authority.
- `docs/user-manual/audit-log.md`: the `agent.reattach` refusal row; the
  `viz.fleet_topology.invalidate` row, which today says the request forced a cache invalidation
  and now records a rebuild from stored bodies with no agent contacted; `topology.push.rejected`'s
  `reason` detail (`ip_conflict`, `reclaim_conflict`) and the paths that write each topology verb.
- The ADR-2002 incident paragraph: a pointer to this ADR. ADR-2002's WS-4 replay text and
  `docs/fleet-viz-invariants.md`'s PR-10 section: rewritten, and their "Amendment pending:
  ADR-0073" banners (added with this ADR) removed.

The same changes fix known truth-drift:
- the proto comment's "5-20 KB" and "once per two heartbeats" (`agent.proto:155-159`);
- `fleet_topology_store.hpp:194` ("invalidates the cache");
- `fleet-viz-invariants.md`'s "whose `ts`" and "5-20 KB struct";
- the `server.cpp` "60 s cache" comment on `claimed_ips()` (about l.19297).

## Implementation slices

Small PRs, in order. Slices 0-2b are wire-compatible; slice 0b waits for acceptance, and slices 0, 1,
2 and 2b could land early if the owner allows it (open point 17). Slices 3-10 are the
breaking release and merge to `dev` inside one release window. ADR-0074 gates its own waves at
5,000 agents (its Conflict 7); slice 10's measurement uses the same counts. Slice 1 measures
per-agent bytes on the agent, at no fleet count.

**Sequencing against acceptance.**
- Slices 3-10 wait for this ADR to be Accepted, and so for ADR-0074's ratification (*Depends on*).
- Slices 0-2b are additive and change no wire behaviour, but they are still implementation of a
  Proposed ADR. Slice 2b in particular creates a durable Postgres schema that nothing reads until
  slice 7b. Slice 0b waits for acceptance (decided by the owner on 2026-11-03). Whether slices 0,
  1, 2 and 2b may merge before acceptance is still the owner's call (open point 17); none has a
  tracking epic yet, and the implementing PRs open one.
- **Slice 7b against ADR-0074 wave 2.** If 7b lands before wave 2, reattach carries today's replay
  authority (D14, *Authority is unchanged*). Wave 2 gates the route write on a verified
  per-session agent signature (its exit criterion: a CONNECTED notification without one changes no
  route), and slice 11 adds the post-reattach challenge the owner decided on 2026-10-30 (D14), so
  slice 11 must land with wave 2: if 7b is on `dev` without it when wave 2 lands, every reattached
  agent is left with no route after a server restart until it reconnects.

**No release or pilot build between slice 3 and slice 10.** From slice 3, status tags and topology
are inert on `dev` (tags until slices 4-6, topology until slice 9), so a build cut in that range has
no fleet gauges, no Guardian generation re-push and no `/viz` topology for any agent. No release
tag, release candidate or pilot deployment is cut from `dev` while slices 3-10 are partly merged.
Likewise, no release tag, release candidate or pilot is cut with slice 11 merged until ADR-0074
defines and tests the re-bind of a live session's signing key after a mid-session certificate
renewal (D16, *key*).

0. **Gateway: collect after any request of 64 KiB or more** (`yuzu_grpc_stream_h.erl`). Interim and
   independent; measurable on the harness at once.
0b. **Gateway: retire management `ListAgents`, `GetAgent` and `QueryInventory`** (D14, D15). It
    includes the proto deprecation (`option deprecated = true;`, the gateway answering
    `UNIMPLEMENTED`; nothing deleted), the gpb regen, the eunit updates, and the docs
    (`architecture.md`, `capability-map.md`, `erlang-gateway-blueprint.md`, `user-manual/gateway.md`).
    The mgmt `auth_fun` admission tests (`yuzu_gw_authz_rpc_tests.erl`) use `ListAgents` as their
    probe. They are re-pointed, never deleted, so a positive-admission case remains: an admitted
    peer calling a retired path gets `UNIMPLEMENTED` and a refused peer `UNAUTHENTICATED`, or the
    probe moves to `WatchEvents`. It depends on no other slice, but waits for this ADR to be
    Accepted (decided by the owner on 2026-11-03; open point 17). With these reads gone, the
    hostname and plugin list held by the per-agent owner process have no reader either; the
    gateway-only change that stops that process keeping them follows 0b and waits with it (the same decision, recorded
    in ADR-0074's wave 0).
1. **Agent jitter and measurement.**
   - `agents/core/include/yuzu/agent/jitter.hpp` with its unit tests (injected source), then the
     jittered heartbeat and pump sleeps through it (D9).
   - `yuzu_agent_heartbeat_bytes`. The would-be-delta histogram needs slice 2's class table, so it
     lands there.
   - An audit that no server heartbeat-age threshold sits under 1.2 × 30 s plus margin.
2. **Shared pure headers and the Echo digest.**
   - `common/include/yuzu/status_tag_classes.hpp` and `status_tag_digest.hpp`, with completeness
     and canonical-form tests.
   - Echo `content_digest` (`schema_minor` bump) and its classification list.
   - The pump records digest, `last_pump_at` and outcome, and the rig measures the fraction of
     runs whose digest changes (*Bandwidth*).
   - `yuzu_agent_heartbeat_would_be_delta_bytes`, computed locally from the class table, which
     measures the tag saving before the wire changes (removed in slice 5).
2b. **`AgentRegistrationStore`, written on every successful registration** (direct and gateway).
    It is additive and wire-compatible, so it could land early if the owner allows it (open
    point 17). Records accumulate before anything reads them, so this slice also registers the
    store in the decommission cascade (all four steps of `agent_decommission.hpp`), adds its
    `docs/postgres-migration-ladder.md` row and adds its data-inventory entries: it is the first
    slice to persist per-agent rows.
3. **Proto and gpb.**
   - `StatusTags` (carried as `bytes`), `TopologyDigest`, `ReportTopology`, `ProxyTopology` and
     `ProxyReattach`.
   - Mark heartbeat fields 3 and 4 `[deprecated = true]` (not removed, D15), and add Register
     field 8.
   - Regenerate the gateway gpb modules.
   - The minimal compiling removal of every field-3/4 reader and writer.

   The C++ readers and writers go here: the agent's field-4 attach and field-3 build, and the
   server's field-3 and field-4 reads. The gateway's handling of fields 3 and 4 (the per-tag
   checks and snapshot coalescing) goes in slice 7; until then the gateway screens and coalesces
   fields that are now always empty. That much is harmless, but the gateway's byte estimate is
   not: `yuzu_gw_heartbeat_buffer:estimate_bytes/1` (about l.686-690) counts only the session id,
   `fleet_snapshot_json` and the status-tags map, and it feeds the 64 MiB buffer cap, the
   oversize screen and chunk packing. So this slice, not slice 7, makes it add
   `byte_size(status_tags_pb)` and an encoded-size bound for the topology digest; otherwise from
   slice 5 the cap and the oversize drop stop bounding what the buffer holds.

   The tree is coherent but tags and topology are inert until slices 4-9 land: tags until slice 6
   (slice 4 applies them, slice 5 sends them, slice 6 heals divergence), topology until slice 9. In
   particular slice 8 makes the server accept `ReportTopology`, but nothing sends it until slice 9
   adds the agent sender and the gateway proxy, so `/viz` has no topology from slice 3 to slice 9.
4. **Server tags.** `AgentHealthStore::apply`, the D3 ingestion order (including the tag caps moved
   from the gateway), the Register-side consumer, hooks on the merged view, and
   `yuzu_server_heartbeat_tags_total`. An outcome that needs a resync is counted only; slice 6 adds
   the request.
5. **Agent tags.** State and interval maps, the base and delta, full on Register,
   `yuzu.started_at`, `yuzu.uptime_s` removed, agent tag metrics.
6. **`__resync__`, both ends.**
   - Agent: reserved dispatch, decision function, dedup claim.
   - Server: the pending set and the issuer, its lifecycle (owner, stop, join and teardown
     position) and its `background_jobs.hpp` row (D8), and its call site in heartbeat ingestion
     (D3); a test that a shutdown during each wait and during a held write joins within the
     bound;
     `--tag-resync-rate` and `--topology-resync-rate`, the per-agent intervals and the backoff after
     `rejected`; the resync metrics (`yuzu_server_tag_resync_total`,
     `yuzu_viz_topology_resync_total`, `yuzu_server_resync_pending`); the reply drop at ingest;
     minting, the exec-tracker skip, the catalogue pairs, and the operator-surface refusal;
     the two `SystemReservedPush` enumerators, `kSystemReservedPushes` from 4 to 6 and the SCOPE
     OF THE BYPASS entries; the issuer's own gateway forwarder (the `send_system_reserved`
     variant that never uses `gw_pending_`, the pure batching function with its never-empty
     `agent_ids` and 2,000-id rules, at most 8 forwards in flight and one per (cluster, action),
     `timeout_seconds` 10 with a 15 s client deadline, the set-membership response classifier
     and the per-agent outcome rule, `TryCancel` at stop) and its tests; the `send_to` check
     function shared by `send_to` and the variant, returning its cause, with the
     per-OS-behind-a-gateway refusal test on the issuer path and the per-OS refusal backoff; the
     tri-state kill-switch denial classifier (set: `send_failed`; `Error` or enabled on the
     re-read: the pass ends, `deferred`) and its three-outcome test; and the forwarders'
     mutex-guarded in-flight `ClientContext` table, with the TSan stop-versus-completion race
     test. The multi-agent forward is a
     prerequisite to reshape before ADR-0074 D5 wave 2 (open point 20).

   Covers both `tags` and `topology`; the `topology` action is inert until slice 8.
7. **Gateway opacity.** Keep-newest whole-heartbeat coalescing; the per-tag checks and the
   tag-strip path removed (`heartbeat_invalid` stays for the remaining drops); pass-through and
   lexical eunit.
7b. **Reattach, both ends.**
    - Server: `ProxyReattach` with the shared adopt function, its rate limit and the
      `retry_after_ms` derivation, the step-6 `register_agent` refusal mapping, the
      `yuzu_agents_registered_total` skip, the shared SPKI-principal helper for the
      `agent.reattach` row, and the peer-guard override.
    - Gateway: the per-session `RATE_LIMITED`/`DEGRADED` requeue timer that clears
      `recent_replays`, with full jitter and a 0 floored at 1 s; replay sends ids; all three Register copies and the plugin-name lists removed (this also removes ADR-0074's
      G2a and G2b stopgaps); owner restart from ids; `NO_RECORD` closes the stream.
    - Agent: no reconnect change (already jittered, `reconnect_backoff.hpp`, #5990).
8. **Server topology.** `ReportTopology`, digest confirm, the D6 slot changes, `stale_reason`,
   retain-on-disconnect, age rebasing, the topology resync trigger, the fetcher removed, server
   topology metrics; the re-claim audit queue, its drain on the issuer and
   `yuzu_viz_topology_reclaim_audit_total` and `yuzu_viz_topology_reclaim_audit_queued`, with a
   stop-during-drain test and the bounded 1 s per-pass steady-state drain; the heartbeat path's
   after-the-stop-flag re-claim drop (logged at WARN, counted `dropped`) and its stop test (D6).
9. **Gateway topology and agent sender.**
   - Gateway: `report_topology/2` with its permit pool and cap, `ProxyTopology`, the peer-guard
     override.
   - Agent: the per-connection sender (D7), pump default 60 s, `--topology-interval` and
     `--no-topology`.
10. **Surfaces and docs.**
    - MCP and REST `stale_reason` and descriptions.
    - The alert rules (`YuzuHeartbeatTagDivergenceSustained`, `YuzuVizTopologyResyncBacklog` and
      `YuzuAgentsTagsAbsent`, `YuzuAgentRegistrationStoreWriteFailing`,
      `YuzuVizTopologyReclaimAuditDropped`); this is the only slice
      that adds them, except that slice 11 adds `YuzuStateSignatureRefused` and
      `YuzuReattachChallengeDegraded` (D13).
    - Every doc listed above, the upgrading.md section and the changelog fragment.
    - The harness and rig rerun recorded as the measured outcome, using ADR-0074 D14's method.
    - The chaos scenarios S1-S6 (*Tests*) recorded with their results, and the two freshness SLIs
      (D13) measured.
11. **Signed state content and the reattach challenge (lands with ADR-0074 wave 2;** owner
    decisions of 2026-10-30, D14 and D16**).**
    - Agent: the signed envelopes for heartbeat state (with the `TopologyDigest`) and for
      `TopologyReport`, bound to agent id, session id, challenge epoch, kind and a per-kind
      sequence, re-signed on every send; answering a session-start challenge arriving mid-stream
      after a reattach, carried as `__session__.challenge`; no longer populating
      `RegisterRequest.status_tags_pb`; the topology body cap of 2 MiB less 4 KiB.
    - Server: verification in the stated order (cap, signature, then parse), outside every lock
      with the floor advanced by a locked re-check, the parsed key held as a refcounted handle, and
      the `BatchHeartbeat` per-chunk bound measured; refusal of unsigned
      payloads; no state applied before the challenge verifies, and the tags resync after it;
      `RegisterRequest.status_tags_pb` ignored; the `bad_signature`, `replayed` and
      `unverified_session` outcomes, `BAD_SIGNATURE`, and the `agent.state.bad_signature` audit
      row; the post-reattach challenge, `challenge_pending` on the session and the route row,
      the shared `challenge_pending` predicate in `send_to` and
      `send_to_all` and the `routable` refusal, the `challenge_pending` zero-reach cause at all
      five cascade sites, the floors and epoch held in the session record, the reconciler re-application after verification, and
      the server-side uninstall and tombstone on failure or expiry; the challenge counter, gauge
      and audit verb (`bad_signature` always, the rest at most once per agent, gateway peer and
      outcome per 10 min); `--reattach-challenge-timeout`, `--reattach-challenge-concurrency` and
      `--reattach-connected-wait`; the CONNECTED-wait deadline resolving `send_failed`; the
      issuer-owned `CompletionQueue`, its polling thread and call objects, and their stop drain;
      challenge priority over resyncs and the challenge-backlog `RATE_LIMITED` admission; the
      per-agent back-off after three keep-record failures; the `mu_` then `stream_mu` order; the `__session__.challenge` catalogue pair, the
      `session_challenge` enumerator (`kSystemReservedPushes` to 7) and its exec-tracker skip and
      ingest drop; the challenge forwarded through the issuer's bounded forwarder after CONNECTED,
      never `gw_pending_`; the single-winner challenge transition under `stream_mu` and the amended
      `AgentSession` publication-discipline comment; the expiry swept by the issuer's pass; the
      registration record's `session_id` cleared on failure so the next replay answers
      `NO_RECORD`; the `degraded` outcome; `REPLAYED` and `UNVERIFIED_SESSION` with the agent's
      retry rules; the `unsigned` outcome and `yuzu_server_agents_state_unsigned`;
      `YuzuStateSignatureRefused` and
      `YuzuReattachChallengeDegraded` and the oldest-pending age gauge; the one-answer slot and
      `yuzu_server_reattach_challenge_extra_answer_total`; the challenge verifier
      pool and the polling thread's no-blocking rule; the `closed` flag ordering in `stop()`; the
      challenge gate on wave-2 ProxyRegister sessions; the `gateway_route_store`
      `challenge_pending` column, its migration step and `routable` change; the per-gateway
      challenge cap and the CONNECTED duplicate and re-target rule; the `cert_invalid`,
      `superseded`, `unsupported` and `capacity` outcomes; the MCP `execute_instruction`
      `challenge_pending` output-schema arm, `agents_challenge_pending` and its `retry_after_ms`
      (with `check-mcp-retry-hints.py`), and the A4 reason on `/api/command` and the legacy
      forwarder; the D6 rule that a refused heartbeat refreshes liveness only; the old-gateway
      refusal and `yuzu_server_gateway_refused_total`; the carrier's entries in
      `is_protective_action` and `plugin_owns_protective_actions` (no kill-switch outcome), with
      `tests/unit/test_protective_actions.cpp` gaining both rows and `__session__` in its tie
      loop (its "quarantine control set plus `__guard__.push_rules` only" test renamed), and
      every set-enumerating text amended (the carrier paragraph lists them); the
      `gateway.upstream.refused` verb; state-path audit rows queued to the issuer drain and
      `yuzu_server_audit_state_rows_total`; zero-registration of every alerted series;
      `YuzuGatewayRefusedPreWave2` and `YuzuStateAuditRowsDropped`.
    - Proto and gateway: the additive envelope fields in both proto copies and the gateway's
      `*_pb.erl`, passed through unchanged (checked by `check-proto-codegen.sh`); `session_id`
      kept top-level and unsigned; `estimate_bytes/1` counting the heartbeat envelope, with an
      EUnit oversize case.
    - Tests: the forged full ProxyRegister; the replaced-while-pending session (`superseded`); the
      blackholed-plus-healthy and 40-gateway waves; the re-targeting CONNECTEDs; the expired-leaf
      answer and its back-off; the degraded read with no back-off; the route-store column; the
      session held pending past 90 s keeping its slot; the pre-wave-2 gateway refusal;
      a gateway-altered, stripped or replayed payload is refused and changes nothing; a
      pre-restart signed full set replayed after a restart and a reattach is refused (new epoch);
      honest reordering across the two paths and a lost-ack retry are accepted; a signed payload
      through a real gateway relay verifies; a reattached, unverified session receives no command
      of any kind, broadcast included (exact send set), and no route, a quarantine stored in the
      window is re-applied from the stored record after verification, and is uninstalled and tombstoned on a bad or
      missing answer; containment is re-applied after verification; the D14 tests (no second
      reattach after an expiry, a bounded forwarder count with a blackholed management plane,
      the challenge surviving a gateway relay byte for byte, verification racing expiry under
      TSan, an uninstall during an in-flight verify under ASan, two copies of one payload applied
      once, `stop()` with a challenge pending); the three-switch exemption test (whole-action,
      per-OS and unreadable switch on `__session__.challenge`, every challenge still issued and
      verified) and the operator-surface refusal test; S1 and S2 re-run with slice 11 on. Signing and
      verification costs are measured on the wave-2 rig at the heartbeat rate.

## Open points for the owner

Points 4, 5 and 6 follow directly from the 2026-10-26 opaque-relay ruling (no parsing and no
per-agent state in the gateway). They are listed for the owner to confirm the consequence, not to
make a new choice.

1. **Typed `TopologyDigest` field instead of a status tag** (D5). Recommended. Under tag deltas, a tag
   would also churn the state digest on every pump.
2. **Retain-on-disconnect for 300 s** replaces evict-on-disconnect (D6). It amends a fleet-viz
   invariant (UP-5). IP claims are still released immediately; a `disconnected` cube lingers up to
   five minutes.
3. **Removing the legacy dispatch fetcher** (D10). Cold start becomes placeholders that fill over
   minutes.
4. **`StatusTags` carried as `bytes`** (D2). Opacity by type. The cost is a nested-serialization
   idiom unusual in this proto set.
5. **The gateway's per-tag checks move to the server** (D3, D4). The gateway protects the server
   only from an oversize heartbeat.
6. **Keep-newest coalescing** (D4). An upstream outage costs one tag resync per agent whose state
   changed during it.
7. **A new `AgentRegistrationStore` rather than widening `OfflineEndpointStore`** (D14). They have
   different write cadences and owners, at the cost of some overlapping columns.
8. **Registration-store write failures are set-and-proceed** (D14). The agent still registers; the
   cost is a later re-registration on reattach.
9. **`observed_peer` stays at the gateway and is sent on reattach.** It is the one registration-time
   fact the server cannot rebuild.
10. **`yuzu.uptime_s` retired for `yuzu.started_at`** (D1).
11. **Pump default 60 s**: changed-host topology lags up to about 82 s instead of up to about 60 s
    today (a 30 s pump, `agent.cpp`'s snapshot pump, then up to one 30 s heartbeat to carry it).
12. **Unsigned state content on the heartbeat, and the unsigned topology body** (D16). *Decided by
    the owner on 2026-10-30:* the agent signs its `StatusTags` deltas and full sets, the
    `TopologyDigest` and the `TopologyReport`, and the server rejects anything a gateway altered.
    Lands in ADR-0074 wave 2 (slice 11). Kept here, numbered, so references stay stable.
13. **How reattach meets ADR-0074 D5's per-session signature** (D14). *Decided by the owner on
    2026-10-30:* after a reattach the server sends a signed challenge, and the agent must answer it
    before the route is published or any command is routed to it; its carrier is exempt from every
    enablement gate (point 21, decided 2026-11-01). Lands in ADR-0074 wave 2
    (slice 11). Kept here, numbered, so references stay stable.
14. **Per-RPC balancing of `GatewayUpstream`** (*Server stores*). As written, the per-replica,
    in-memory delta base needs every heartbeat of one agent session to reach one replica for the
    life of a gateway upstream connection, and per-RPC balancing is unsupported. Supporting it needs
    either a shared delta base (a fleet-wide store written on every state change) or a
    per-session-sticky route from gateway to replica. The owner decides whether to support it, and
    if so which; until then the precondition stands and is documented for operators.
15. **Freshness objectives** (D13). The ADR defines two SLIs, the tag-sync share and the topology
    freshness share, and slice 10 measures them. It sets no target. The owner decides whether either
    becomes an SLO, and at what value, once the measured values exist.
16. **A fleet-wide topology off switch** (*Configuration*). Today the only way to stop topology is
    `--no-topology` on each agent. A fleet-wide switch would need new mechanism, for example the
    server answering every `ReportTopology` with a new refusal and issuing no `__resync__.topology`.
    The owner decides whether one is needed.
17. **Whether slices 0-2b may merge before this ADR is Accepted** (*Implementation slices*). They are
    wire-compatible and additive, but they implement a Proposed ADR, and slice 2b creates a durable
    Postgres schema (`agent_registration_store`) that nothing reads until slice 7b and that
    accumulates rows from its first deployment. The alternative is to hold every slice until
    acceptance. The owner decides, and names the tracking epic. *Decided by the owner on 2026-11-03
    for slice 0b only:* it waits for acceptance (recorded in ADR-0074's wave 0). Slices 0, 1, 2 and
    2b remain open.
18. **Per-gateway fairness of the reattach rate limit** (D14 step 1). The `--reattach-rate` bucket
    is per replica and shared by every gateway, so one gateway (a large honest replay, a buggy one,
    or one holding a valid but compromised certificate) can delay session install, and with it
    command and containment routing, for other gateways' agents for the length of a storm. The
    alternative is a per-gateway-peer share keyed on the peer's SPKI or identity, as
    `PrincipalQuota` keys the OTA bounds. The owner decides.
19. **`YuzuAgentsTagsAbsent` during a planned staged rollout** (D13, *Upgrade (breaking)*). As
    written it raises a ticket once un-upgraded agents have been present for 24 h, which a rollout
    staged over more than a day is expected to trigger, so it fires on a planned state. The
    alternatives are to gate it on an `absent` rate that is not falling, to make its window a
    rollout-policy setting, or to keep it as an explicit reminder ticket. The owner decides.
20. **The gateway resync forward under ADR-0074 D5 wave 2** (D8). The issuer sends one
    `SendCommand` per (cluster, action) with up to 2,000 `agent_ids` and one command, which is the
    only shape `SendCommandRequest` allows today and what keeps a cluster at about 200 agents/s
    with a silent target. D5 binds each command signature to one agent id, so this cannot stay
    once wave 2 lands. The alternatives are an additive per-agent `CommandRequest` field on
    `SendCommandRequest` (a proto addition), or one forward per agent from the bounded forwarder
    set (which, at 8 in flight and a 10 s deadline, drops a silent-target cluster's rate to well
    under one agent per second). The owner decides, before wave 2.
21. **The challenge carrier and the enablement gates** (D14). *Decided by the owner on
    2026-11-01:* `__session__.challenge` joins the protective set (`is_protective_action`), so no
    kill switch, and no unreadable switch, can hold it back, and containment always reaches
    gateway agents. Lands in ADR-0074 wave 2 (slice 11). Kept here, numbered, so references stay
    stable.
22. **Deltas or full set on digest change** (D2, D3; *Considered options* 20). Deltas are the
    drafted shape; the alternative removes the base, `removed` and the merge at the cost the table
    there shows. Recommended: decide on slice 2's measured `f`, before slice 3 fixes the proto shape, and adopt the full-set shape if the
    fleet's `f` is below about 0.04, where the difference is under about 0.5 MB/s per 100,000
    agents. The owner decides, and names the threshold.
23. **`__resync__` as its own reserved name** (D8 (e)). Recommended: keep it, for the reasons D8
    gives; the alternative is further `__sync__` actions with a carve-out in the hardware
    sync-status route. The owner confirms.
24. **Topology on its own unary rather than `ReportInventory`** (*Considered options* 3).
    Recommended: keep `ReportTopology`; the alternative adds a per-key refusal map to
    `InventoryAck` and one source whose claimed hash is authoritative. The owner confirms.

## Update (2026-12-03): a reattach still meets the enrolled-id proof; the owner row keeps the witnessed certificate

> **Pointer (2026-12-06).** ADR-0074's update of 2026-12-06 (D2, "What the gateway keeps for a
> reattach") replaces this section's choice to keep the witnessed certificate with a SHA-256
> fingerprint the gateway keeps and a durable leaf copy the server keeps. This section governs
> slice 7b until ADR-0074's slice S6 adds the fingerprint field and amends it.
> The amendment is this ADR's update of 2026-12-07, below.

Decided by the owner (Nathan Dornbrook) on 2026-12-03, as decision 113 of the mTLS/topology decision
record (decision 98 is the G2a/G2b stopgap decision that slice 7b later removes). Recorded as a
dated section; the text above is not rewritten. Where this section and the text above disagree, this
section governs, and the sentences it supersedes are named below.

**Why this update.** D14 and slice 7b were written before PR #8356 ("refuse agent re-registration
without proof of identity", WP01) merged. Since #8356, re-admitting an already-enrolled agent id
is ONE decision, `server/core/src/agent_reregistration_gate.hpp` (applied by
`agent_reregistration_apply.hpp`), shared by direct `Register` and gateway `ProxyRegister`
(`docs/pki-architecture.md`, "Re-registration proof (WP01)", and the PKI routed-concern row). On the
gateway path its evidence is the client certificate the gateway witnessed on the agent's connection,
which `yuzu_gw_agent_service:register_checked/2` sets on the request unconditionally
(`gateway_attested_peer_cert_pem => peer_cert_pem(Ctx)`,
`gateway_attests_peer_cert => yuzu_grpc:witnessing(Ctx)`; `peer_cert_pem/1` in the same module
PEM-encodes the DER certificate from `yuzu_grpc:peer_cert/1`, or answers `<<>>` when none was
presented). Slice 7b as written deletes the stored RegisterRequest and sends ids only, so a
reattach would carry no evidence at all. The gap was found in the governance run of PR #9384 (the
G2a register-once stopgap, ADR-0074 wave 0) as finding `g8p5-arch-1`, recorded in that branch's
`governance.d/PENDING-wave0-g2a-register-once.3kpDSC.jsonl`. This update's own governance run is
recorded in `governance.d/adr0073-7b-keep-attested-cert.yGdbj8.jsonl`.

**The decision.**
- The slimmed owner row KEEPS two fields of the RegisterRequest: `gateway_attested_peer_cert_pem`
  (the witnessed certificate, PEM, empty when none was presented) and `gateway_attests_peer_cert`
  (whether the listener could witness). They are the values `register_checked/2` set, not anything
  the agent sent. The pending row carries them from Register to the owner row, so D14's list of
  what the pending row keeps grows by these two fields.
- The registry row keeps the owner-row key, as G2a (PR #9384, ADR-0074 wave 0) links it with
  `{owner, Key}`, and the replay worker (`yuzu_gw_upstream`, which walks the registry rows) reads
  the two fields from the owner row through it. Removing G2a removes the stored request body, never
  that link. The value is the one `register_checked/2` built (a fresh off-heap binary), never a
  sub-binary of a decoded message.
- A reattach re-presents them: `ReattachRequest` gains the two fields (an addition, never a
  subtraction, per D15), filled from the owner row, with the types `RegisterRequest` gives them:

  ```proto
  string gateway_attested_peer_cert_pem = 4;   // as RegisterRequest field 8; empty when none
  bool gateway_attests_peer_cert = 5;          // as RegisterRequest field 9
  ```

  `ReattachRefusal` gains `UNPROVEN` as its next enum number, appended and never renumbered.
- `ProxyReattach` runs the same enrolled-id proof decision before it changes anything. It EXTENDS
  `agent_reregistration_gate.hpp` and its apply helper; it never adds a reattach-local skip, a
  second decision or a second certificate verifier. The check runs after step 3 (the enrollment
  status read) and before step 4, under the step-2 lock, so a refusal leaves the route directory and
  the registry untouched, as the gate does before `registry_.register_agent` today. Running it under
  the lock deliberately differs from ProxyRegister, which runs the gate before
  `registration_lock_for`: the gate's callbacks (`leaf_state`, `attested_leaf_proves`, the audit
  sink) must never take `registration_lock_for` or any lock ordered before it, the order stays
  per-agent lock then pool lease, and the hold time is bounded by the pool's bounded acquire and the
  statement and lock timeouts. ProxyReattach reads the hooks and the mode under #8356's lifetime
  contract, which holds because it is registered on the same `agent_server_` builder
  (`GatewayPeerGuardedService`); it copies the hooks once per call and never defers the
  reference-capturing audit sink past the handler. A reattach
  carries no enrollment token, so its evidence is the witnessed certificate alone. It is built as
  ProxyRegister's `run_reregistration_gate` builds it (`gateway_service_impl.cpp`):
  `transport_can_prove` is the kept `gateway_attests_peer_cert`; `cert_proves_identity` is
  `attested_leaf_proves` over the kept PEM, called only when that marker is true, the mode is not
  `off` and the hook is wired (a throw is no proof); `token_presented` is always false. The apply
  helper's `TokenReenrol` route therefore cannot occur on reattach; if it ever did, it maps to
  `UNPROVEN`, never to an adopt, and a unit test pins that mapping.
- **Session-id authority alone was considered and rejected.** It would make reattach a path around
  the gate: a session admitted in `audit` mode without proof would be readmitted after a server
  restart under `enforce`, and an identity an operator revoked in the meantime would be reattached,
  where a fresh Register on the same connection would be refused. The two paths must give the same
  answer, which is what "ONE decision" means.

**Outcome mapping.** Reattach answers values, never gRPC statuses (D14). The gate's outcomes map as
`ProxyRegister` answers them today:

| Gate outcome under `--agent-reregistration-proof` | ProxyRegister answers (today) | ProxyReattach | Gateway action | Breaker |
|---|---|---|---|---|
| admitted (`no_leaf_on_record`, `proven_by_leaf`; any outcome in `audit` mode; `off`; hooks unwired because this install has no CA of its own) | continues | continues to step 4 | as D14 | as D14 |
| refused in `enforce` (`no_proof`, `unattested_gateway`, `revoked_identity`) | `UNAUTHENTICATED` | new refusal `UNPROVEN` | disconnect the agent's stream | success |
| the `agent_leaf_state` read failed in `enforce` (`lookup_failed`) | `UNAVAILABLE` | `DEGRADED` | keep the stream; requeue after `retry_after_ms` | neutral |

Only the `agent_leaf_state` read maps to `DEGRADED`. The revocation read inside
`attested_leaf_proves` fails closed to "no proof", like a throw, so a Postgres fault on that read
alone answers `UNPROVEN` and disconnects, exactly as ProxyRegister answers `UNAUTHENTICATED` for it
today. That is a disconnect caused by a store fault, which D14 otherwise avoids; it is accepted here
because the agent heals by re-registering, and the wave is the one S1 measures. If slice 7b needs
`DEGRADED` there, the shared hook becomes tri-state for all three callers, never a reattach-local
variant.

Today's replay (and G2a's) re-presents the stored request, and the gateway handles the WP01
refusal by keeping the stream (the catch-all error arm of `yuzu_gw_upstream:replay_send/4` does not
disconnect) and leaving the breaker untouched (the WP01 clause of
`yuzu_gw_upstream:record_result/2`). Reattach deliberately disconnects instead, as `NOT_ENROLLED`
does; that WP01 clause stays for ProxyRegister.

`UNPROVEN` disconnects, as `NOT_ENROLLED` does, because the fallback is the same: the agent
reconnects with its jittered backoff and sends a fresh Register over a new TLS handshake, presenting
whatever leaf it now holds. The kept certificate cannot help any session whose connection presented
no certificate that proves the id but which holds a live leaf by the time it reattaches. That
includes the commonest gateway case, a first enrolment over a certless bootstrap connection
(ProxyRegister issues the leaf in its response, after the handshake), as well as a token
re-enrolment over such a connection and a presented leaf that expired since Register. Under
`enforce`, a server restart therefore disconnects every such agent once; it heals on the agent's
next connection, which presents its leaf, so on a witnessing listener there is no lockout and no
bypass, but those agents send a full Register during the restart storm. In `audit` (the default)
they are admitted and counted. The outcome is counted on the existing
`yuzu_register_reregistration_total` family with a third `path` value, `gateway_reattach`, seeded to
0 like the other two, and its audit rows are the ones the shared apply helper writes
(`agent.reregistration_refused`, `agent.reregistration_unproven`); reattach adds no second audit
verb. Per-id rows carry `path=gateway_reattach` in their detail; the budgeted aggregate summary rows
carry no path, so the audit-mode soak reading is by the metric label, not the audit row. Both per-id
row budgets in `agent_reregistration_apply.hpp` are process-wide and keyed without a path:
`reregistration_unproven_budget()` for the `audit`-mode `agent.reregistration_unproven` rows (the
one whose dropped ids the aggregate summary rows name) and `reregistration_audit_budget()` for the
`enforce`-mode `agent.reregistration_refused` rows. A reattach storm can therefore use up the per-id
rows that direct and ProxyRegister re-registrations would otherwise get in that window. Slice 7b
either gives the unproven aggregate summary rows per-path counts or keeps the budgets shared and
says, in the audit-log doc, that a dropped row's path is recoverable only from the metric. An
`UNPROVEN` answer also writes the `agent.reattach` audit row with `result=refused`, as
`NOT_ENROLLED` does. A `DEGRADED` answer writes no `agent.reattach` row (D14 counts it only), but
the shared helper still writes `agent.reregistration_refused` with result `failure` for the
`lookup_failed` behind it, although the stream is kept.

**Failure outcomes the implementation must keep.**
- *A missing field reads as no witness.* An owner row restored without the fields, or a gateway
  that sends `ReattachRequest` without them, presents an empty PEM and `false`, which the gate reads
  as `unattested_gateway`: fail closed, and under `enforce` every agent with a live leaf is
  disconnected on every server restart. proto3 cannot tell a default `false` from a listener that
  cannot witness, so the gateway ships `ProxyReattach` and both fields in ONE release, never the
  RPC first.
- *A listener that cannot witness is a lockout under `enforce`, not a heal.* The agent's reconnect
  Register is refused too (`unattested_gateway`, as `docs/pki-architecture.md` already rules), so
  the agent loops on its backoff (TLS handshake, Register, leaf read, refusal) until the listener
  is fixed. A `revoked_identity` loops the same way until the leaf expires or the operator acts.
  This is #8356's existing behaviour reached by a new route, not a new rule.
- *A store fault reads as a security event.* `cert_proves_identity` is a plain bool, and the
  revocation read runs while the evidence is built, before `agent_leaf_state`. A fault on it alone
  is counted `outcome="no_proof"` and audited `agent.reregistration_refused` with result `denied`,
  indistinguishable from an impostor, and pages `YuzuAgentReregistrationRefused`; during a Postgres
  brownout on a restart this is fleet-scale, and each refusal adds a full Register, which adds load.
  ProxyRegister has the same masking today; reattach multiplies it by the fleet. While the fault
  lasts the agent does not heal: its fallback Register goes through the same revocation read and is
  refused too, so it loops on its backoff until the fault clears. S1 adds two runs under `enforce`
  that fail 100% of revocation reads, one for 10 s and one for 120 s, asserting that the Register
  retry rate stays within the agents' jittered backoff mean, that every agent is adopted within one
  backoff period after the fault clears, and that `YuzuAgentReregistrationRefused` resolves. Slice
  7b sets, from those runs, the threshold beyond which the tri-state hook above becomes required,
  and slice 10 records it. Absent a measured threshold, the tri-state hook is required before
  reattach under `enforce` is documented as supported.
- *Renewal coupling.* Renewal revokes nothing today, so a kept older leaf still proves the id. If a
  future change revokes a superseded leaf on renewal with any reason other than `reenrolled`, the
  kept certificate becomes a `revoked_identity` refusal; that change must handle reattach.
- *ADR-0074 wave 2.* If wave 2 re-binds a session to a renewed certificate, it decides whether the
  re-bind refreshes the owner row's fields; this update does not.

**What this supersedes in the text above.**
- D14, "What the gateway keeps per agent": the sentence "It keeps **no** ... certificate or
  attestation" no longer covers the witnessed certificate and its marker. It still holds for
  everything else, including the agent-supplied `machine_certificate`, `attestation_signature` and
  `attestation_provider`, the enrollment token and the CSR.
- D14, step 3: "revocation ... does not gate reattach, just as it does not gate the ProxyRegister
  fast path today" is no longer true of any of the three paths (Register, ProxyRegister, reattach).
  Since #8356 a revoked, unexpired agent identity is refused by the gate (`revoked_identity`), on
  Register, ProxyRegister and now reattach.
- D14, "Authority is unchanged": replay and reattach authority rests on three things, not two: the
  gateway's peer authorization, the agent's durable enrolled status, and the WP01 proof of identity.
- *Tests*, Gateway eunit: "replay sends `ProxyReattach` with exactly the three fields" becomes the
  five fields (`agent_id`, `session_id`, `observed_peer` and the two witnessed fields, 4 and 5);
  `observed_peer` is still the raw origin, never the `unknown` display substitute.
- Slice 7b: "replay sends ids" becomes ids plus the two witnessed fields, and "all three Register
  copies ... removed" keeps these two fields on the owner row and the pending row; the server half
  adds the gate call and the `UNPROVEN` mapping.
- D14's `ReattachRefusal` enum comment and its outcome table gain `UNPROVEN`, as mapped above, and
  D14's fallback ("On `NO_RECORD` or `NOT_ENROLLED`, the gateway ... disconnects") covers
  `UNPROVEN` too.
- D14, the pending row: "keeps only `agent_id`, the observed origin, `conn_key` and
  `registered_at`" adds the two witnessed fields, and the Subscribe match copies them to the owner
  row.
- D14, "Reattach is a continuation": a successful reattach still writes no `agent.registered` or
  registration audit row, but one the gate would refuse under `enforce` writes
  `agent.reregistration_unproven` (`audit` mode, result success), and a refused one writes
  `agent.reregistration_refused` (`enforce`), from the shared helper.
- *Consequences, Security*, "Its authority is unchanged": the authority is the three-part one above.
  *Routed concerns*, "Authentication and enrollment": ProxyReattach runs the WP01 gate as well as
  matching the ProxyRegister fast path, and the PKI / internal CA row (`agent_reregistration_*`,
  the gateway witness fields) routes slice 7b to security-guardian, cpp-safety, gateway-erlang and
  docs-writer.
- D13: `yuzu_server_agent_reattach_total{outcome}` gains `unproven`, seeded to 0; a
  `lookup_failed` counts as `degraded`.
- "Ids only" now means ids plus the two witnessed fields wherever the text above says it: the
  Decision summary's `ProxyReattach{agent_id, session_id, observed_peer}`, D14's "two ids and a
  peer address", and D16's "Reattach itself carries ids only". On D16: the kept certificate is the
  gateway's attestation of a past handshake (R-6 stands). It does not replace ADR-0074 D5's
  post-reattach challenge, which still lands with wave 2 (slice 11).
- *Sequencing*, "Slice 7b against ADR-0074 wave 2": "today's replay authority" is the three-part
  authority above.
- *Gateway memory*: "live state falls by the retained Register" is reduced by the kept certificate.
- D8, "Combined Postgres rate after a server restart": a reattach now also costs the gate's
  `CaStore::agent_leaf_state` read and, when a certificate is presented, the revocation read inside
  `attested_leaf_proves`, both under the per-agent lock and in the default `audit` mode as well as
  `enforce`. That is about six operations per reattach rather than four (about eight from ADR-0074
  wave 2), so the combined per-replica figure rises accordingly; it is still unmeasured, and slice
  7b's S1 run measures it.
- *Tests*, S2 and the S1/S2 rerun with slice 11: "a reattach whose read fails answers `DEGRADED`
  without closing a stream" and "no session torn down on a degraded revocation read" hold for an
  `agent_leaf_state` read fault, or in `audit` or `off`. Under `enforce`, a fault on the gate's
  revocation read answers `UNPROVEN` and disconnects, and S2 records that count.
- *Tests*, S1: "no agent reconnects except `NO_RECORD`" becomes "except `NO_RECORD` and, under
  `enforce`, `UNPROVEN`", and S1 records the `UNPROVEN` count for each N and asserts that the
  resulting Register wave (each `UNPROVEN` agent pays a TLS handshake and a full Register, not a
  reattach) stays within the D8 per-replica Postgres figure. The six per-reattach operations S1
  verifies are D8's four plus the two new reads named above.

**This is a connection fact, not registration state.** The certificate is the one the agent
presented in the TLS handshake of the connection the gateway still holds, and the TLS
CertificateVerify already proved the agent holds its key. Keeping it is consistent with the owner's
"no per-agent state beyond the connection" ruling. It is public material, not a secret: it grants
nothing by itself, and the server remains the only verifier (`attested_leaf_proves_identity`: it
chains to this install's CA, is inside its validity window, names the claimed id, and is not
revoked). Because it belongs to the connection, it can only age: a certificate that expired or was
revoked since Register no longer proves the id, and the gate then decides exactly as it would for a
fresh Register on that connection: an expired one is refused under `enforce` if the agent holds
another live leaf and is admitted (`no_leaf_on_record`) if it holds neither a live leaf nor a
revoked, unexpired one; a revoked, unexpired one (revoked for any reason other than `reenrolled`) is
`revoked_identity`, refused under `enforce` whatever else the agent holds; one revoked as
`reenrolled` beside the agent's newer live leaf is `no_proof`, the restart wave above. The trust
placed in the gateway is unchanged from #8356: a compromised, pin-authorized gateway can assert any
certificate (`docs/pki-architecture.md`, residual R-6), so this closes the unauthenticated-caller
hole for reattach, not a malicious gateway.

**Accepted memory cost.** About 1 to 2 KB per agent while a client certificate is presented (PR
#9384's governance review estimated about 0.9 KiB of PEM for a P-256 agent leaf; an RSA-2048 leaf is
larger), and close to nothing for a session that presented none (an empty binary and a boolean). The
PEM is an off-heap reference-counted binary shared by the pending and owner rows, so it falls in the
binary term of *Gateway memory* above and counts in full toward ADR-0074 D14's all-in 64 KiB
per-agent check, on top of the about 45 KiB of remaining live state stated there. The owner accepted
the cost on 2026-12-03.

**Tests and docs that slice 7b adds because of this update.**
- Tests: a reattach with the kept certificate under `enforce` is adopted; one with no certificate
  against a live leaf answers `UNPROVEN` and the gateway disconnects the stream; a revoked identity
  answers `UNPROVEN`; an `agent_leaf_state` read failure answers `DEGRADED` and keeps the stream; a
  revocation-read failure answers `UNPROVEN`; a kept certificate past its `notAfter` answers
  `UNPROVEN` when the agent holds another live leaf and is adopted (`no_leaf_on_record`) when it
  holds none; a `ReattachRequest` with field 4 empty and field 5 false answers `UNPROVEN`
  (`unattested_gateway`) under `enforce` and, under `audit`, is admitted, counted
  `path=gateway_reattach` and fires `YuzuAgentReregistrationUnattestedGateway`, and an S1 variant
  with a gateway that sends no fields, in `audit`, asserts that alert fires, which is how an
  operator sees a gateway that sends neither field before turning on `enforce`; an owner-restart
  test shows the two fields survive in the owner row, and a replay-path test shows the replay
  worker sends them; a TSan run covers a concurrent ProxyReattach and ProxyRegister for one agent
  id and a shutdown drain with a reattach in flight; and
  `tests/test_reregistration_gate_wiring_lexical.py` is extended so that
  `ProxyReattach` must call the shared gate.
- Docs: `docs/pki-architecture.md` "Re-registration proof (WP01)" and the PKI routed-concern row
  name `ProxyReattach` as the third caller of the ONE decision, in the change that ships it, not
  before, and they state that reattach answers the refusals as `ReattachRefusal` values (`UNPROVEN`,
  `DEGRADED`), not gRPC statuses, because the gateway, not the agent, consumes them;
  `docs/user-manual/metrics.md` lists `gateway_reattach` and `unproven`.
- Metrics and alerts: the `yuzu_register_reregistration_total` HELP text and its seeding loop in
  `server.cpp` gain `gateway_reattach`; `YuzuAgentReregistrationUnattestedGateway` widens to
  `path=~"gateway_proxy|gateway_reattach"`; `YuzuAgentReregistrationWouldRefuse` (audit) and
  `YuzuAgentReregistrationRefused` (enforce) have no path filter, so they fire on the restart-storm
  wave above, an expected self-healing event. Slice 7b edits `YuzuAgentReregistrationRefused` (an
  existing rule, so the observability routed row applies) to a restart-aware condition, for example
  holding it for a window after the server start time or alerting on `revoked_identity` and a
  sustained rate only, because a one-shot wave at restart must not page, and gives
  `YuzuAgentReregistrationWouldRefuse` (`audit` mode, whose description says not to switch to
  `enforce` while it fires) the same restart-aware treatment, or its runbook says `no_proof` on
  `gateway_reattach` after a restart is expected; `tests/prometheus/yuzu-alerts.test.yml` gains
  cases for the new path and the restart hold. `YuzuAgentReregistrationLookupFailed` has no path
  filter either and fires on `gateway_reattach`; its summary and runbook say a reattach keeps the
  stream (`DEGRADED`) rather than being refused `UNAVAILABLE`.
- Runbook, one checklist in `docs/user-manual/security-hardening.md`: a restart wave of `no_proof`
  on `gateway_reattach` under `enforce` is expected and self-heals; a revocation-read fault reads as
  `no_proof` and loops until the store recovers; `lookup_failed` on reattach means `DEGRADED`, the
  stream kept, even though it writes an `agent.reregistration_refused` row. The audit-mode soak
  reading before turning on `enforce`: `unattested_gateway` and `revoked_identity` on
  `gateway_reattach` are blockers; `no_proof` there is the expected restart wave (sessions whose
  connection presented no certificate that still proves the id: certless connections, including
  first enrolments over a certless bootstrap, and certificates since expired or superseded by
  re-enrolment), and reattach counts the same session again on each restart, so it never reaches
  zero and is read per path, not as "must be 0".
- Upgrade notes, `docs/user-manual/upgrading.md` and `docs/user-manual/gateway.md`. In every
  deployment, set `witness_client_cert` on every gateway's agent listener before `enforce` (the
  listener reads it at start; in a fresh deployment, set it before the gateway first starts). A
  deployment of a build before the first production release follows the hard-cutover deployment
  contract (`docs/user-manual/upgrading.md`): every server, gateway and agent runs that build, with
  no order between components. The rollout order that follows applies only to an upgrade between
  production releases, which the contract supports from the first production release onward, as
  each release's upgrade notes state (the 2026-12-05 "Deployment contract amendment" in
  `upgrading.md`, which lands with PR #9619 ahead of this PR). For such an
  upgrade, upgrade gateways to the release that ships `ProxyReattach` with both fields (an older
  gateway, or a missing field, reads as `unattested_gateway`, a restart lockout under `enforce`).
  Restart each gateway, for its upgrade and to load the setting (one restart can do both), only if
  every agent it holds runs a build with the #5183 reconnect fix (0.15.0 or later), and otherwise
  upgrade those agents first: a gateway restart disconnects every agent on that node, and an agent
  without the fix stays wedged afterwards. In every deployment, do not turn on `enforce` until
  every gateway has started with the setting. Expect agents whose session connected without a
  certificate to disconnect once at each server restart under `enforce`; verify in `audit` that
  `YuzuAgentReregistrationUnattestedGateway` is silent, then turn on `enforce`. `gateway.md`'s
  description of the breaker-neutral WP01 replay refusal is updated for reattach's disconnect.
- `docs/enterprise-readiness-soc2-first-customer.md`'s WP01 control text adds `ProxyReattach`, the
  restart wave and the `agent.reattach` rows, and keeps its rule of naming the mode whenever it
  claims proof is required.

## Update (2026-12-05): slice 3 is a tags-only cut; `RegisterRequest.status_tags_pb` is field 10

Decided by the owner (Nathan Dornbrook) on 2026-12-05, as decisions 120 and 121 of the
mTLS/topology decision record. Recorded as a dated section; the text above, including the
2026-12-03 update, is not rewritten. Where this section and the text above disagree, this section
governs, and the sentences it supersedes are named below.

**Decision 121: `RegisterRequest.status_tags_pb` is field 10, not 8.** D2 was written when
`RegisterRequest` ended at field 7. PR #8356 (`df2851d309`, 2026-11-17, the day after this ADR's
last edit) took fields 8 and 9 for `gateway_attested_peer_cert_pem` and
`gateway_attests_peer_cert`, in all three proto copies on `origin/dev`
(`proto/yuzu/agent/v1/agent.proto`, `gateway/priv/proto/agent.proto` and
`gateway/priv/proto/yuzu/agent/v1/agent.proto`). The next free number is 10, so D2's sketch reads:

```proto
message RegisterRequest {
  // fields 1-9 unchanged
  bytes status_tags_pb = 10;          // serialized StatusTags, full = true, interval empty; base for the first heartbeat
}
```

`HeartbeatRequest` is unaffected: fields 5 and 6 are still free on `origin/dev`, so
`HeartbeatRequest.status_tags_pb = 6` stands. The 2026-12-03 update's "as RegisterRequest field 8"
refers to `gateway_attested_peer_cert_pem`, which is field 8, and is correct.

**Decision 120: slice 3 is a tags-only cut.**
- Slice 3 adds `StatusTags` (carried as `bytes`), `HeartbeatRequest.status_tags_pb` (field 6) and
  `RegisterRequest.status_tags_pb` (field 10), marks `HeartbeatRequest` field 3 (`status_tags`)
  `[deprecated = true]` with its ADR-0073 comment (nothing deleted or reserved, D15), regenerates
  the gateway gpb modules, and makes the minimal compiling removal of every C++ field-3 reader and
  writer (the gateway's Erlang field-3 reads stay until slice 7, below). Its `estimate_bytes/1`
  change adds `byte_size(status_tags_pb)` plus that field's tag and length prefix (at most 6 bytes,
  so the estimate stays an upper bound), with a `status_tags_pb` case in the upper-bound eunit. The
  gateway's existing coalescing already keeps the newest heartbeat's fields, so `status_tags_pb`
  passes through it unchanged.
- Slice 3 adds no topology or reattach proto (`TopologyDigest`, `HeartbeatRequest.topology`
  (field 5), `ReportTopology`, `ProxyTopology`, `ProxyReattach`) and leaves `HeartbeatRequest`
  field 4 (`fleet_snapshot_json`) alone: not deprecated, and its agent writer and its server and
  gateway readers unchanged. `/viz` therefore keeps its current topology vehicle while the tag
  slices land.
- Slice 3 still waits for open point 22, as the text above says ("Slice 3 (proto) waits on that
  decision"; "before slice 3 fixes the proto shape"): the full-set option would leave
  `base_digest` and `removed` in `StatusTags` for good under D15, so the shape is chosen once.
- **The topology half moves to slice 8**, the first topology slice, so that field 4 goes in one
  slice, on every component:
  - protos: `TopologyDigest` and heartbeat field 5, `ReportTopology` and `ProxyTopology`, field 4
    marked `[deprecated = true]`, and the gpb regeneration for them;
  - the `GatewayPeerGuardedService` override for `ProxyTopology`, its `proxy_topology` `rpc` label
    and its test row (D7), because the peer-guard test walks the service's method set and fails on
    an unguarded addition;
  - the minimal compiling removal of every field-4 reader and writer: the agent's topology attach
    block, the server's field-4 branch of `HeartbeatIngestion::ingest`, and the gateway's field-4
    handling listed in D10 and D13 (newest-snapshot coalescing, snapshot-first eviction,
    send-without-snapshot, the `snapshot_oversize` and `snapshot_evicted` drop reasons, and the
    screen's `fleet_snapshot_json` exclusions), with their eunit;
  - D4's keep-newest whole-heartbeat coalescing, which replaces the snapshot coalescing in the same
    change (doing it earlier, while field 4 is live, would drop snapshots);
  - the encoded-size bound for the topology digest in `estimate_bytes/1`.

  Slice 9 then adds the gateway's `report_topology/2` and the agent sender, as written; the
  peer-guard override it lists has moved to slice 8.
- **`ProxyReattach` and its messages move to slice 7b**, the only slice that uses them, in the
  shape the 2026-12-03 update gives them (`ReattachRequest` fields 4 and 5, `UNPROVEN`). Slice 7b
  therefore also carries their proto addition to `proto/yuzu/gateway/v1/gateway.proto` and both
  `gateway/priv/proto` gateway copies, and the `gateway_pb.erl` regeneration that
  `check-proto-codegen.sh` gates. This makes the 2026-12-03 rule that `ProxyReattach` and both
  fields ship in one gateway release true by construction.
- **`/viz` topology is broken from slice 8 until slice 10 lands** (the owner asked for this to be
  stated plainly). Whenever the topology half lands, the legacy field-4 vehicle stops at that
  slice. Topology data can flow again once slice 9 adds the sender and the gateway proxy, but
  `/viz` topology is treated as broken, and no build in that range is relied on for it, until slice
  10 adds the surfaces and records the measured outcome.
- This update does not change the release-window rule: slices 3-10 still merge inside one release
  window, and no release tag, release candidate or pilot is cut while they are partly merged.
  Whether the tags-only cut allows a shorter window is not decided here.

**Open point 22 is not decided.** The owner deferred it on 2026-12-05 (decision 122) until `f` is
measured by slice 2's would-be-delta metric. His stated direction, pending that measurement and
not a decision, is to send four deltas and then the full set on the fifth.

**What this supersedes in the text above.**
- D2, the `RegisterRequest` sketch: "fields 1-7 unchanged" and `status_tags_pb = 8` become
  "fields 1-9 unchanged" and `status_tags_pb = 10`.
- D3 and *Tests*, the lexical test that no source reads or writes heartbeat fields 3 or 4: it is
  split. Field 3 is covered for the C++ sources from slice 3 and for the gateway's Erlang from
  slice 7, when the gateway's per-tag checks go and its other field-3 reads (the status-tags term
  of `estimate_bytes/1` among them) go, replaced by the ingress drop below; field 4 is covered
  everywhere from slice 8 except that same drop, which slice 8 extends to field 4. The test's
  declared gateway exemption is that one drop site in `yuzu_gw_agent_service:heartbeat/2`, for
  field 3 from slice 7 and for field 4 from slice 8. The test scans
  production source only; test trees are out of its scope, so a test may send field 3 or 4 on
  purpose (the bound cases below do), and the other test sites that write `status_tags` move to
  `status_tags_pb` in the slice that removes their reader.
- D4, "its `status_tags_pb` (field 8) never enters gateway state": field 10. D4's
  `estimate_bytes/1` counting the new fields in slice 3: the tag field in slice 3, the topology
  digest in slice 8. D4's keep-newest whole-heartbeat coalescing: slice 8.
- D10, *Proto*: field 3 is deprecated in slice 3 and field 4 in slice 8, not both at once; D10's
  gateway snapshot items and D13's retirement of the two snapshot drop reasons land in slice 8.
- D13, the peer-guard RPC set: it grows from five to six in slice 7b (`proxy_reattach`) and to
  seven in slice 8 (`proxy_topology`), and its `static_assert` changes in each, not once; the
  pre-seeded denied series go from 40 to 48 in slice 7b and to 56 in slice 8. *Docs to update*'s
  "40 to 56" and "five to seven" are the end state: slice 7b's docs give 48 and six.
- D15's list of fields 3 and 4 deprecated together: as for D10.
- *Consequences*, the changelog: slice 3's fragment names the tag protos and the field-3
  deprecation, with no new RPCs; slice 8's names the topology protos, the field-4 deprecation and
  the `/viz` outage from slice 8 until slice 10, and the retired `snapshot_oversize` and
  `snapshot_evicted` drop reasons; slice 7's names the field-3 ingress drop; slice 7b's names
  `ProxyReattach`.
- Slice 3, the topology and reattach protos, heartbeat field 4's deprecation, "add Register field
  8", the field-3/4 reader and writer removal, the agent's field-4 attach and the server's field-4
  reads, and the topology-digest bound in `estimate_bytes/1`: cut to the tag subset above; the
  topology parts go to slice 8 and `ProxyReattach` to slice 7b. Slice 3's "The gateway's handling
  of fields 3 and 4 (the per-tag checks and snapshot coalescing) goes in slice 7": the field-3
  handling stays in slice 7, and the field-4 handling, snapshot coalescing included, goes in
  slice 8.
- Slice 3, "topology until slice 9 ... `/viz` has no topology from slice 3 to slice 9", and
  *Sequencing*, "From slice 3, status tags and topology are inert on `dev` (tags until slices 4-6,
  topology until slice 9)": from slice 3 only the tags are inert (until slice 6); topology is
  unaffected until slice 8 and treated as broken from slice 8 until slice 10.
- Slice 7, "Keep-newest whole-heartbeat coalescing": moves to slice 8; slice 7 removes the per-tag
  checks and the tag-strip path, replaces the gateway's other field-3 reads as below, and touches
  nothing of field 4.
  Field 3 stays in the proto (D15), so gpb still decodes it from any agent, and once the per-tag
  checks are gone nothing else bounds it. Slice 7 therefore does not simply delete the
  status-tags term of `estimate_bytes/1`: it drops field 3 at ingress, removing it from the
  decoded heartbeat in `yuzu_gw_agent_service:heartbeat/2` before the heartbeat is handed to the
  buffer, so field 3 never reaches the buffer, the estimate or the encoder. That keeps every bound
  `screen_tags` gives today (the estimate, the one-chunk check, the in-memory size of the tag map,
  and the encoder's UTF-8 safety), because the field is gone rather than counted, and it agrees
  with D4's "no longer decodes, counts, size-checks or UTF-8-repairs individual tags". The drop
  site is the lexical test's declared gateway exemption (field 3 here; slice 8 adds field 4). Tags
  sent in field 3 are then always discarded, where today they are kept unless over a bound: from
  slice 3 no agent of this build writes field 3, so the drop affects only a hostile agent or an
  agent of an earlier build. Slice 7's changelog fragment says so, and if slice 7 ships after the
  first production release, its upgrade notes state that an earlier agent's field-3 tags are
  discarded and its tags stay dark until that agent is upgraded (the "Deployment contract
  amendment" in `docs/user-manual/upgrading.md`, which lands with PR #9619 before this ADR
  is accepted). Slice 7 adds eunit cases in which a heartbeat carrying a
  large field 3, and one whose field 3 alone would push it past one chunk, reach the buffer without
  field 3. Another mechanism would need a further dated update of this ADR.
  Slice 8 does the same for field 4 (`fleet_snapshot_json`, a `bytes` field) when it removes the
  snapshot handling: it drops field 4 at ingress at the same site, under the same exemption, so
  the snapshot index, `snapshot_oversize` and `snapshot_evicted` go with nothing replacing them,
  and the byte cap evicts whole sessions only (`buffer_full`). Its eunit case is a heartbeat
  carrying a field 4 large enough to pass one chunk, which reaches the buffer without it. Slice 8's
  changelog fragment names the retired drop reasons.
- Slice 9, "the peer-guard override": moves to slice 8.

## Update (2026-12-07): a reattach presents the certificate's fingerprint; the server keeps the leaf

Decided by the owner (Nathan Dornbrook) on 2026-12-06, as decision 132 of the mTLS/topology
decision record ("yes to fingerprint plus server copy"), which revises decision 113 (the 2026-12-03
update above). ADR-0074's update of 2026-12-06 (D2, "What the gateway keeps for a reattach") states
the same decision for the gateway as a whole; this section is the matching ADR-0073 update that D2
says slice 7b's text gets. It is recorded as a dated section on 2026-12-07; the text above,
including the 2026-12-03 and 2026-12-05 updates, is not rewritten. Where this section and the text
above disagree, this section governs, and the sentences it supersedes are named below.

**The decision.**
- The gateway keeps the SHA-256 fingerprint of the witnessed leaf, not the certificate. The
  fingerprint is computed by the gateway over the DER certificate it witnessed in the TLS handshake
  (`yuzu_grpc:peer_cert/1`), never over anything the agent sent; it is empty when no certificate was
  presented. The server computes its side over the exact DER bytes it received (field 8 PEM-decoded,
  or its own mTLS peer certificate), never over the PEM text and never over a re-encoding of a
  parsed certificate, and a test pins that the gateway's and the server's fingerprints of one leaf
  are equal. The pending row and the slimmed owner row keep it and `gateway_attests_peer_cert`, in
  place of `gateway_attested_peer_cert_pem`.
- The server keeps a durable copy of each agent leaf it accepts, written when it first sees that
  leaf, so a leaf from a customer CA could be matched as well as one in `ca_issued`. Its store,
  location, failover, sizing, retention and write site are ADR-0074 slice S6's (ADR-0074, D2's
  update of 2026-12-06 and its slice-requirements bullet before Open questions); this section fixes
  only what a reattach does with it. The copy is public material, not a secret, so ADR-0010's
  secret-column rule does not apply to it.
- `ReattachRequest` gains a fingerprint field, an addition, never a subtraction (D15):

  ```proto
  string gateway_attested_peer_cert_pem = 4 [deprecated = true];  // deprecated when field 6 is added (below); never written or read after it
  bool gateway_attests_peer_cert = 5;                             // as RegisterRequest field 9; unchanged
  bytes gateway_attested_peer_cert_sha256 = 6;                    // SHA-256 of the witnessed leaf's DER; 32 bytes, or empty when none
  ```

  Field 4 stays declared, is marked `[deprecated = true]` and is ignored: the gateway never fills
  it and the server never reads it. It is never deleted, renumbered or reserved (D15; the owner's
  standing rule against proto subtractions). ADR-0074 D2's "registration message" is
  `ReattachRequest`, the message that replaces the registration replay; `RegisterRequest` gains no
  fingerprint field, because the server computes the fingerprint from the leaf it receives.
- `ProxyReattach` builds the gate's evidence as the 2026-12-03 update says, with one change:
  `cert_proves_identity` is the server's lookup of its leaf copy by `agent_id` and fingerprint,
  followed by `attested_leaf_proves` over the stored leaf (chain, validity window, revocation and
  identity, re-checked on every reattach). A fingerprint the server cannot match, an empty one, or
  one that is not exactly 32 bytes is no proof (`cert_proves_identity` false), which the gate
  decides as it decides an empty PEM today: refused under `enforce` for an id with a live leaf on
  record (`no_proof`), admitted with none (`no_leaf_on_record`). No reattach-local refusal is added.
  The lookup is one more hook on the shared `AgentIdentityHooks` (`agent_reregistration_gate.hpp`),
  never a reattach-local decision and never a second verifier. A failed read of the leaf copy is
  handled as the 2026-12-03 update handles a failed revocation read: it fails closed to no proof and
  answers `UNPROVEN` under `enforce` for an id with a live leaf on record, and the tri-state hook
  rule stated there covers this read too.
- `RegisterRequest` is unchanged and field 8 (`gateway_attested_peer_cert_pem`) is still read on
  ProxyRegister. It is not deprecated here: on that path it is the only carrier of the leaf the
  server verifies and stores as its copy, and from which it computes the fingerprint. The direct
  `Register` never reads it (the gateway-witness fields are gateway-authoritative,
  `docs/pki-architecture.md`); there the copy is taken from the server's own mTLS peer certificate.
  Decision 132 says the PEM fields stay. An owner-session instruction of 2026-12-07 (not a
  numbered decision) asked for field 8 to be deprecated and ignored as well; doing so would leave
  the server no leaf to verify or store on ProxyRegister, so it was not applied until the
  owner confirmed. **Confirmed by the owner (Nathan Dornbrook) on 2026-12-08, as decision 137
  of the mTLS/topology decision record:** field 8 stays and is not deprecated, because on
  ProxyRegister it is the only way the server receives the certificate it verifies and keeps as
  decision 132's durable copy. The only certificate-text field deprecated and ignored is
  `ReattachRequest` field 4.

**When it lands.** ADR-0074 D2 puts the fingerprint field in its slice S6, and until then slice
7b's rule (the owner row keeps the witnessed certificate) governs. That stands. If S6's leaf-copy
store and the fingerprint field land before slice 7b, slice 7b ships `ReattachRequest` with field 4
already deprecated, never written or read. If slice 7b lands first, it ships as the 2026-12-03
update says and S6 makes the switch in one change: the gateway fills field 6 and stops filling
field 4, the server reads field 6 and stops reading field 4, and field 4 is marked deprecated.

**What the switch costs.** A server that has switched reads no PEM, so a reattach from a gateway
that has not (field 6 empty, field 5 true) is no proof; a gateway that has switched sends no PEM, so
a server that has not finds none, which is no proof either. Either way, under `enforce`, for an
agent holding a live leaf, it answers `UNPROVEN`, the gateway disconnects, and the agent heals with
a fresh Register, the restart wave the 2026-12-03 update describes; in `audit` it is admitted and
counted. No upgrade order avoids it, so S6 ships both halves in one release. A gateway that sends
neither field 5 nor field 6 still reads as `unattested_gateway`. Before the first production
release, the hard-cutover deployment contract applies (`docs/user-manual/upgrading.md`); for an
upgrade between production releases, S6's upgrade notes state the one-time wave.

A leaf copy lost in a failover is the same case as an unmatched fingerprint (ADR-0074 D2): for an
id with a live leaf on record, refused under `enforce`, disconnected, and re-stored on the next
Register.

**Memory.** The gateway keeps 32 bytes of fingerprint per agent with a presented certificate, plus
term overhead, in place of about 1 to 2 KB of PEM today and about 7.6 KB under ADR-0074's ML-DSA-65
leaves (ADR-0074, D14's update of 2026-12-06, Memory). (ML-DSA was deferred on 2026-12-08, so the leaf stays ECDSA: about
0.7 to 0.8 KB of PEM for the leaf alone, the 1 to 2 KB above being
the earlier rounded range; ADR-0074, "Update (2026-12-08)".) *(→ 2026-12-08, later: agent leaves move to ECDSA P-384, pending a measurement, about 30 bytes larger; the fingerprint stays 32 bytes; ADR-0074, "Update (2026-12-08, later): response to the reported elliptic-curve weakness".)* A registration in flight still carries the
full leaf through the gateway while it is pending (ADR-0074 D14).

**Trust is unchanged.** The fingerprint grants nothing the kept certificate did not: both are public
and both rest on the gateway's attestation of a past handshake (`docs/pki-architecture.md`, residual
R-6), and the server still verifies the leaf itself on every reattach. A compromised, pin-authorized
gateway can present the fingerprint of any leaf it has seen, as it could present the certificate.

**What this supersedes in the text above.**
- The 2026-12-03 update, "The decision": the owner row and the pending row keep the fingerprint and
  `gateway_attests_peer_cert`, not `gateway_attested_peer_cert_pem`; "the value `register_checked/2`
  built (a fresh off-heap binary)" becomes the fingerprint the gateway computed there; its proto
  sketch gains field 6 and marks field 4 deprecated, as above; `cert_proves_identity` is the
  lookup-then-verify above, not `attested_leaf_proves` over the kept PEM.
- The 2026-12-03 update, "Failure outcomes", the missing-field case: an empty field 6 with field 5
  true is no proof, which the gate decides as it does an empty PEM today (`no_proof` against a live
  leaf, `no_leaf_on_record` against none), never `unattested_gateway`; field 5 false stays
  `unattested_gateway`.
- The 2026-12-03 update, "Accepted memory cost": replaced by *Memory* above.
- The 2026-12-03 update, "This is a connection fact": it still holds, of the fingerprint; the
  certificate whose age the paragraph describes is now the server's stored copy of that leaf.
- The 2026-12-03 update, *Tests*: "a `ReattachRequest` with field 4 empty and field 5 false" becomes
  field 6 empty and field 5 false; "the two fields survive in the owner row" means the fingerprint
  and the marker. Slice 7b (or S6, whichever adds field 6) adds, each for an id with a live leaf on
  record: an unmatched fingerprint answers `UNPROVEN` under `enforce`; a fingerprint of the wrong
  length answers `UNPROVEN` under `enforce`; a failed leaf-copy read answers `UNPROVEN` under
  `enforce`; a reattach carrying field 4 alone answers `UNPROVEN` under `enforce` (the server
  ignores it); and the same unmatched fingerprint with no leaf on record is admitted
  (`no_leaf_on_record`). And `tests/test_reregistration_gate_wiring_lexical.py` requires the lookup
  to go through the shared hooks.
- The 2026-12-03 update, "What this supersedes", the five-field eunit case and "ids plus the two
  witnessed fields": the witnessed fields are the marker and the fingerprint; field 4 is never sent.
- Elsewhere in the 2026-12-03 and 2026-12-05 updates, once field 6 is added: "the kept
  certificate" or "the kept PEM" on reattach (among them "its evidence is the witnessed certificate
  alone", *Renewal coupling*, the *Tests* cases "with the kept certificate" and "a kept certificate
  past its `notAfter`", and its supersedes bullets on D14 "What the gateway keeps per agent",
  *Gateway memory* and D16) means the server's stored copy of the leaf whose fingerprint the gateway
  kept; "the two witnessed fields" and the 2026-12-05 update's "`ReattachRequest` fields 4 and 5"
  mean fields 5 and 6; and "with the types `RegisterRequest` gives them" does not cover field 6,
  which is `bytes` and has no `RegisterRequest` counterpart.
- The pointer at the head of the 2026-12-03 update: this section is the amendment it names.
