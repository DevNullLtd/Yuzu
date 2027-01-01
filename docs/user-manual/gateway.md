# Yuzu Gateway

The Yuzu gateway is an Erlang/OTP application that sits between agents and the
C++ server, enabling the platform to scale beyond the capacity of a
single server process.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture) -- PARTIALLY IMPLEMENTED
- [Core Proxy Functions](#core-proxy-functions) -- PARTIALLY IMPLEMENTED
- [GatewayUpstream Service](#gatewayupstream-service) -- PARTIALLY IMPLEMENTED
- [Configuration](#configuration)
- [Building and Testing](#building-and-testing)
- [Gateway Clustering](#gateway-clustering) -- PARTIALLY IMPLEMENTED
- [Prometheus Metrics](#prometheus-metrics) -- PARTIALLY IMPLEMENTED
- [Reference](#reference)

---

## Overview

**Status: PARTIALLY IMPLEMENTED**

At scale, the C++ server's single-process gRPC architecture hits limits:
each Subscribe bidi stream holds a per-agent mutex, and broadcast operations
iterate all agents serially. At millions of agents this creates lock convoys,
thread exhaustion, and single-box ceilings.

The gateway solves this by owning the **command fanout plane** (Subscribe
bidi streams to agents, command dispatch, response aggregation) while the
C++ server retains the **control plane** (enrollment, auth, inventory,
dashboard, REST API).

The key scaling insight is that Erlang can sustain millions of lightweight
processes, each holding the state for one agent's bidi stream, with no
mutexes -- message passing provides serialization.

---

## Architecture

**Status: PARTIALLY IMPLEMENTED**

```
Operators (browser, REST API, CLI)
    |
    v
+-----------------------------------------------+
|           yuzu-gateway (Erlang/OTP)            |
|                                                |
|   +----------+  +----------+  +----------+    |
|   | gw_node1 |  | gw_node2 |  | gw_nodeN |    |
|   +----------+  +----------+  +----------+    |
|        |              |             |          |
|    agent_proc     agent_proc   agent_proc      |
|    agent_proc     agent_proc   agent_proc      |
+--------+--------------+------------+----------+
         |              |            |
         v              v            v
    +---------+    +---------+  +---------+
    | Agent 1 |    | Agent 2 |  | Agent M |
    +---------+    +---------+  +---------+
         |              |            |
         +--------------+------------+
                        |
                        | Register, Heartbeat, Inventory
                        v
               +------------------+
               |  yuzu-server     |
               |  (C++ control    |
               |   plane)         |
               +------------------+
```

**Plane separation:**

| Plane | Owner | Responsibilities |
|---|---|---|
| Control | yuzu-server (C++) | Register, Heartbeat, enrollment, auth, inventory, dashboard, REST API, mTLS termination |
| Command | yuzu-gateway (Erlang) | Subscribe bidi streams, SendCommand fanout, response aggregation, streaming relay |

### OTP Process Model

Each connected agent is represented by a single Erlang process (`yuzu_gw_agent`,
a `gen_statem` state machine). The process owns the gRPC stream writer handle;
all writes to that agent go through its mailbox with no mutex contention.

**Agent process states:**

| State | Description |
|---|---|
| `registering` | The first event after the process starts: it enters the routing table (the session was already registered with the server by `Register`) |
| `recovering` | The first event of an agent process restarted after a crash: see [When an agent's owner process crashes](#when-an-agents-owner-process-crashes) |
| `connecting` | Registered, waiting for the Subscribe stream (only for a process started without one) |
| `streaming` | Bidi stream active; agent process owns the stream writer |
| `disconnected` | Stream broken or heartbeat timeout; cleanup and termination |

Memory per agent process is approximately 2 KB base plus the pending command
map. At 1 million agents this is 2--4 GB, trivially shardable across a cluster.

### Module Inventory

The gateway source lives in `gateway/apps/yuzu_gw/src/`:

| Module | Role |
|---|---|
| `yuzu_gw_app` | OTP application behaviour |
| `yuzu_gw_sup` | Top-level supervisor |
| `yuzu_gw_agent_sup` | `simple_one_for_one` supervisor for agent processes |
| `yuzu_gw_agent` | `gen_statem`: one process per agent bidi stream |
| `yuzu_gw_registry` | ETS routing table, plus the node-local session index used by heartbeat admission. It makes no `pg` call: each agent process joins its own `{agent, Id}` group, which a node reads to find an agent held by another node |
| `yuzu_gw_router` | Command fanout coordinator |
| `yuzu_gw_upstream` | Owner of the circuit breaker, the held stream-status notifications and the registration replay; makes no RPC itself (proxied calls run in the caller, notifications and replays in workers; #5695) |
| `yuzu_gw_upstream_regulator` | Permits for proxied `Register` and inventory calls and for replays, with a bounded wait queue whose entries carry the caller's deadline (see "Upstream call permits") |
| `yuzu_grpc_client`, `yuzu_grpc_client_channel`, `yuzu_grpc_client_config` | The upstream gRPC client, unary calls only (see [The upstream client](#the-upstream-client)): `yuzu_grpc_client` makes one call over a connection the channel hands it, `yuzu_grpc_client_channel` keeps a pool of HTTP/2 connections (gun) per endpoint open and reopens them, `yuzu_grpc_client_config` reads `{yuzu_gw, upstream_client}` |
| `yuzu_gw_agent_service` | Agent-facing gRPC server (AgentService proxy) |
| `yuzu_gw_conn` | Connection key (the HTTP/2 connection pid) of an agent-facing gRPC call, read from the call's context or stream |
| `yuzu_gw_heartbeat_admission` | Admission decision for agent `Heartbeat` calls (session held by this node and call on the connection that opened it), rejection counters and the rate-limited summary log line |
| `yuzu_gw_mgmt_service` | Operator-facing gRPC server (ManagementService proxy) |
| `yuzu_grpc_listener` | One gRPC listener per `grpc_listeners` entry: a Ranch listener running Cowboy's HTTP/2 connection with `yuzu_grpc_stream_h` as its only stream handler; a `gen_server` the supervisor starts as one of its last children |
| `yuzu_grpc_stream_h` | Cowboy stream handler: runs the listener's `auth_fun` on the peer certificate, resolves the caller's address (`yuzu_grpc_origin`), routes the call and spawns the handler |
| `yuzu_grpc_origin` | Which address a call is attributed to (transport peer, PROXY protocol header, `x-forwarded-for`); pure |
| `yuzu_grpc`, `yuzu_grpc_stream`, `yuzu_grpc_route`, `yuzu_grpc_runner`, `yuzu_grpc_frame` | The rest of the gRPC layer: context accessors (`peer/1`, `origin/1`, `peer_cert/1`), the stream API handlers use (`send/2`), route table built from the proto modules, handler runner (unary, server-streaming, bidi), and gRPC message framing |
| `yuzu_gw_telemetry` | Telemetry event definitions and handlers |
| `yuzu_gw_gauge` | Periodic gauge emission for Prometheus |
| `yuzu_gw_mem_reclaim` | Gives OS memory back after the agent count drops or turns over in a reconnect storm or a fast start (see "Giving memory back after a drop") |
| `yuzu_gw_mem_trim` | Optional loader of the `malloc_trim` NIF, built on glibc Linux only |
| `yuzu_gw_proto` | Protobuf encode/decode wrappers |

---

## Core Proxy Functions

**Status: PARTIALLY IMPLEMENTED**

### Register Proxy

When an agent calls `Register`, the gateway's `yuzu_gw_agent_service` forwards
the request to the C++ server via `yuzu_gw_upstream:proxy_register/1`. The
server handles enrollment logic (token validation, pending approval queue)
and returns a `RegisterResponse` with a session ID. The gateway relays the
response to the agent and starts an agent process.

The `ProxyRegister` (and `ProxyInventory`) call runs in the process of the agent's
own gRPC request, not inside the `yuzu_gw_upstream` process (#5695), so registrations
go to the server in parallel. Each needs a permit first ("Upstream call permits"
below): 48 at a time for `Register` by default, 8 for inventory. A request that finds
every permit taken waits in a bounded queue with its own deadline, the agent's
`grpc-timeout` less the stream handler's margin; it is refused `UNAVAILABLE` (the agent
retries) when the queue is full, when the queue is too long to serve it in time, or when
its deadline passes first, and a request that ran
out of time while it waited is never sent, so the server never registers an agent
nobody is waiting for. The call to the server gets what is left of that deadline, at
most `upstream_rpc_timeout_ms` (5 s), and sends it as `grpc-timeout`. If the agent's
call is cancelled (the stream is reset, the deadline passes or the connection closes),
the request's process is stopped: its permit or its place in the queue is freed by its
exit, and its reservation is released at once. A call already in flight to the server
is not cancelled. An open breaker, a full queue, a passed deadline and a planned stop
are all answered `UNAVAILABLE`. Stream status, Guardian forwards and registration
replays are not affected.

When the server's built-in CA is active, that `RegisterResponse` now also carries
a signed **per-agent client certificate** — the same certificate an agent would
receive on the direct-connect path (PKI PR5d). The gateway relays the full
response verbatim, so the certificate reaches the agent with no gateway
configuration change. **Revocation note:** revoking a certificate invalidates the
presented leaf but does **not** prevent re-enrollment; to stop an agent from
re-enrolling and re-obtaining a certificate, **deny** the agent (dashboard
Devices → deny). Both the direct and gateway paths reject a denied agent before
signing. (In M1 the agent↔gateway hop is one-way TLS, so the agent's client cert
is not yet verified at the gateway transport — the agent's address reaches the
server as the app-layer `gateway_observed_peer`, which is attribution, not
authentication; the issued cert is for inventory, revocation, and the future
gateway-mTLS cutover.)

The gateway checks the agent id first, before it handles the peer address,
reserves a session or sends anything upstream: an empty, missing or non-binary id,
or one longer than 256 bytes, is answered `INVALID_ARGUMENT` locally (the server's
own bound), and a request the server would answer with a status that only means
"the request was wrong" does not count against the circuit breaker. See "Known
limits" for the exact rules.

### Heartbeat Batching

Individual agent heartbeats are not forwarded one-by-one. Instead,
`yuzu_gw_upstream` buffers heartbeats and sends them in a single
`BatchHeartbeat` RPC at a configurable interval (`heartbeat_batch_interval_ms`,
default 1000 ms, valid 100 to 60000; env override `YUZU_GW_HEARTBEAT_INTERVAL_MS`).

This reduces upstream load from O(agents/interval) to O(nodes/interval).

On RPC failure, the buffered heartbeats are retained for retry on the next
flush cycle rather than being silently discarded. The retained buffer is bounded
in sessions and in bytes (see below).

**One entry per session.** The buffer holds at most one entry per session. A
newer heartbeat for a session that already has an entry replaces the fields of
the older one (the newest status tags and sent time win), except that the newest
non-empty `fleet_snapshot_json` is kept: an agent attaches a snapshot only when
it has a new one and does not resend it, so a replacement that carried no
snapshot must not erase the last one. `yuzu_gw_heartbeat_coalesced_total` counts
each replacement.

**Chunked flush.** A flush is split into chunks of at most about 3 MiB
(estimated), oldest first, so that a `BatchHeartbeat` request the gateway builds
stays under the server's gRPC receive limit of 4194304 bytes (4 MiB). The verdict
of each chunk that succeeds is consumed as usual (see
[What happens when the server restarts](#what-happens-when-the-server-restarts)).
A flush sends at most 8 chunks (about 24 MiB) per cycle (one cycle is
`heartbeat_batch_interval_ms`, 1 s by default); what is left stays buffered for
the next cycle, so a long backlog drains over several cycles. A chunk that fails
for a transient reason (the server is unreachable, a timeout), and the chunks not
yet sent, stay buffered for the next flush; transient server trouble does not lose
heartbeats. A chunk the server rejects with a non-transient status (for example
`RESOURCE_EXHAUSTED`) is split in halves and retried when it holds more than one
heartbeat (a few extra RPCs per bad heartbeat), and a single heartbeat that is still rejected is dropped and counted
(`yuzu_gw_heartbeat_buffer_dropped_total{reason="chunk_rejected"}`), so that it
cannot block the newer heartbeats behind it. A single heartbeat that is by itself
larger than 3 MiB is sent without its snapshot
(`yuzu_gw_heartbeat_buffer_dropped_total{reason="snapshot_oversize"}`, counted
only when a snapshot was present). A heartbeat that is still larger than 3 MiB
after its snapshot is removed (for example from very large status tags), or that
carries more than 512 status tags, or whose status tags are large by themselves (one
tag key or value over about 64 KiB, or more than about 256 KiB of tag bytes in
total), is kept but loses all of its status tags, and is counted
(`reason="heartbeat_oversize"`). The tag size check runs before the UTF-8 repair
described next, so a heartbeat of that size is never repaired: repairing several MiB
of invalid bytes was measured by a security reviewer (a scratch probe, not a rig run)
at 24 ms of the single heartbeat buffer process for 3 MiB, which a misbehaving agent
could repeat on every heartbeat. A heartbeat with a status tag that is
not valid UTF-8 (and within those bounds) is kept with the invalid bytes replaced by replacement
characters, and is counted (`reason="heartbeat_invalid"`). Neither case is
retried or dropped whole, so a session that sends oversized or invalid tags on
every heartbeat still renews its lease and keeps its other telemetry; only the
tags are lost or repaired. A heartbeat whose session id is empty or not valid
UTF-8 is still dropped and counted as `heartbeat_invalid`; heartbeat admission
already rejects such ids, so this is a safety net. The reason is wider than
the metric's HELP text, which is kept short and says only "repaired":
`heartbeat_invalid` counts (a) a status tag with invalid UTF-8 that was repaired
(heartbeat kept), (b) the status tags removed because they were not a map or a
tag was not a binary (heartbeat kept), (c) a heartbeat dropped for an empty or invalid session id, and
(d) a heartbeat the request encoder raised on in a failed chunk, which is dropped.
Before these drop reasons existed, one heartbeat
over the server's 4 MiB limit (5 to 8 MiB of status tags; the gateway had no
inbound size cap) blocked every newer heartbeat until its own session heartbeated
again (verified by two reviewers with a fake server and a real registered agent;
not run on a rig), and an invalid UTF-8 heartbeat made the buffer process crash
and lose every buffered heartbeat (found by a review probe, not on a rig; the
crash was there before this work). On a rig the largest chunk observed was
3,142,583 bytes, under the 3 MiB packing
limit of 3,145,728 bytes; chunk sizes are in no log or metric. The line
`Flushed N heartbeats in M chunk(s)` is logged at INFO only when a flush needed
more than one chunk (M greater than 1) and at DEBUG otherwise.

**Server status codes the gateway reads as "drop this heartbeat".** The gateway
reads `RESOURCE_EXHAUSTED` and `INVALID_ARGUMENT` on `BatchHeartbeat` as a verdict
on the request itself, not on the server's health: the chunk is split and, for a
single heartbeat, dropped and counted as `chunk_rejected`, as described above.
Any other failing status is treated as transient and keeps the data buffered. The
server does not use either of those two codes on this call today (OBSERVED by
reading the handler: it answers only OK or CANCELLED; the one source of
`RESOURCE_EXHAUSTED` on this call is the gRPC receive size limit). A proxy between
the gateway and the server, or a future server change, that returned
`RESOURCE_EXHAUSTED` to ask for a slower rate would therefore make the gateway
drop heartbeats instead of retrying them; use a different status for that case.

**Bounds on the retained buffer.** `max_heartbeat_buffer` (default 10000) is a
number of sessions. When the buffer holds that many sessions, a heartbeat of a
new session is dropped and counted
(`yuzu_gw_heartbeat_buffer_dropped_total{reason="buffer_full"}`); a heartbeat of a
session that already has an entry is still accepted, because it replaces that
entry. `max_heartbeat_buffer_bytes` (default 64 MiB; see "Heartbeat buffer
bounds" under Configuration) caps the bytes the buffer retains. When the buffer is over that cap, snapshots are dropped
oldest first
(`yuzu_gw_heartbeat_buffer_dropped_total{reason="snapshot_evicted"}`), and only when
no entry holds a snapshot any more is the oldest whole session dropped (counted as
`reason="buffer_full"`). What is lost is only older heartbeat state: the agent
sends its next heartbeat on its own interval. The same holds for a dropped
`chunk_rejected` heartbeat: one heartbeat is lost, and the agent sends the next on
its own interval. A `heartbeat_oversize` or `heartbeat_invalid` heartbeat is not
lost: it is forwarded, so liveness is unaffected, and only its status tags are
dropped or repaired.

**Consequences.**

- `yuzu_heartbeats_received_total{via="gateway"}` on the server under-counts while
  a backlog is coalesced. It counts the heartbeats the server received, and fewer
  arrive when several heartbeats of one session are merged into one. It is not a
  count of the heartbeats the agents sent, so do not read a fall in it during or
  just after a server outage as agents going quiet; read
  `yuzu_gw_heartbeat_coalesced_total` and `yuzu_gw_agents_current` beside it.
- After a snapshot is evicted, the topology snapshot the server holds for that
  agent can be older by one agent snapshot cycle (INFERRED from the agent proto
  comment: the agent produces a new snapshot about once a minute and does not
  resend one it already sent).
- The server's gRPC receive limit of 4 MiB is unchanged and is not raised. The
  gateway keeps each request under it instead.

#### Heartbeat admission

Before a heartbeat is buffered, the gateway checks that it belongs to a session
this gateway node holds **and** that it arrived on the HTTP/2 connection that opened
that session's `Subscribe` stream. A session that has registered but not yet
subscribed is held to the connection that sent its `Register`. A session that
is still being started (its `Subscribe` has asked for it and its registration
is not decided yet) is held to the connection of that `Subscribe` stream, for
as long as the stream is open. The check reads
node-local state only: a session held by another gateway node is not admitted here,
and the decision does not depend on what the server currently knows about the
session. A session whose agent process died and is being restarted to recover it
stays held, on the same connection, until the restarted process registers it again
or ends it (see [When an agent's owner process crashes](#when-an-agents-owner-process-crashes)):
a rejection there would make the agent drop the stream being recovered, and the
released agents listed below can wedge on it.

A heartbeat that does not meet both conditions is answered with gRPC `NOT_FOUND`
(`unknown session`), counted, and not buffered or forwarded. The answer is the same
whatever the reason (no session, wrong connection, no usable binding), so the
response does not reveal which condition failed; the reason appears only in the
counters below. A heartbeat that is admitted is acknowledged and buffered exactly as
before.

**`ReportInventory` is admitted the same way.** An inventory report is forwarded to
the server only for a session this node holds, on the connection bound to it (the
`session_id` of the `InventoryReport`, checked by the same rule as a heartbeat). The
check runs before the call asks for an upstream permit, so a peer that never
registered cannot hold the inventory permits or their wait queue, and its decoded
report is dropped at once instead of waiting in that queue. A refused report gets the
same gRPC `NOT_FOUND` (`unknown session`) and is counted in
`yuzu_gw_inventory_rejected_total{reason}` (`unknown_session`, `no_connection`,
`registry_unavailable`, `connection_mismatch`; every series starts at 0). A
connection mismatch is counted there too, not in the `event="security"` heartbeat
family. The gateway logs `ReportInventory refused before forwarding: no session held
on this connection (<reason>)` at warning level, at most once per second with a count
of the lines it suppressed, never with the session id. No audit row is written: a
refused caller holds no session on this connection and the agent listener authenticates
no one, so there is no principal to attribute a row to, and a
row per call would let any peer flood the audit log; the counter and the log line are
the record. The agent sends its inventory
over the same channel as its heartbeats, so a registered agent's reports are admitted.
When one is refused (for example in the moments before it re-registers), the agent
does not re-register for it: its daily-sync scheduler treats any failed
`ReportInventory` as "retry on the next tick" and keeps the report's state, and the
heartbeat on the same connection is what drives re-registration (read from
`agents/core/src/agent.cpp` and `sync_scheduler.cpp`, not run on a rig).

A rejected agent re-registers through its `NOT_FOUND` handling where that handling
works; see below. Where it works, the agent waits an escalating cooldown (2 s on the first
rejection, doubling to a 300 s cap), drops its `Subscribe` stream and registers
again. There is no wire or server change, and no agent change for the supported
topologies. The recovery logic exists from v0.13.0 (checked in the agent source at
the v0.12.0 and v0.13.0 tags), but the released v0.13.0 and v0.14.0-rc6 agents wedge in
their reconnect path with default settings (bug #2182, fixed by PR #5183, shipped in 0.15.0): after the rejection they log `(#1894)` and `Heartbeat thread stopped` and never
re-register (observed, 19 minutes, reproduced on a second agent; the cause is inferred
from the fix). They recover only with `--no-auto-update` (observed with v0.13.0 and
v0.14.0-rc6, re-registering 20 to 21 s after a registry restart; a command-line flag
with no environment variable) or on a build that includes the fix. Agent v0.12.0 and
older never re-register by themselves: they only log `Heartbeat failed` (observed with
v0.12.0 and default settings, 29 failures in 14.5 minutes; a `--no-auto-update` run was
watched for only about 2 minutes and behaved the same, with no re-registration; older than
v0.12.0 is inferred from the agent source, not run) and, for
persistent missing state, stay rejected until restarted or upgraded (a heartbeat that
falls in the short gap between the session leaving the pending table and its agent
process registering can succeed later without re-registration). Upgrade the agents
first, then the gateway, with 0.15.0 or later (the #2182 fix); until the agents are upgraded,
restart an agent that stays rejected (restarting the agent service re-registers
it). Agents that do not connect through the gateway are not affected. Recovery matters
only when heartbeats are rejected, which happens in four cases: a topology that breaks
the one-connection assumption, a gateway running without the session index, a
gateway registry process restart or crash while agent connections stay up (the registry
recreates its tables empty, so every heartbeat for the agents it held is rejected until
they re-register), and, for released agents, a gateway process restart (observed in a graceful SIGTERM run with rc6, v0.13.0 and v0.12.0 together: the released agents did not
notice the lost `Subscribe` stream and got `NOT_FOUND` on the new gateway, rc6 and v0.13.0 then wedged;
in the earlier run v0.12.0 was rejected and v0.13.0 was already wedged from the registry kills; the
branch agent re-registered in 11 to 12 s with no rejections both times; see Connection drain). A
node failover that leaves the session not held by the surviving node is expected to
behave the same way (inferred, not tested).

**Supported topologies.** Agents connect to the gateway agent listener (`:50051`)
directly, or through a path that keeps **one gateway-side connection per agent for the
whole life of its session**: an L4 / TLS-passthrough path (a plain TCP load balancer, an L4
virtual IP, a TLS-passthrough proxy), or a proxy that terminates HTTP/2 **and is
configured for connection affinity**, meaning each client connection gets its own
backend connection, kept for as long as the client connection lives (see
[Keeping each agent on one backend connection](#keeping-each-agent-on-one-backend-connection)).
An HTTP/2-terminating proxy that pools backend connections across clients, or that
sends one agent's calls over several of them (a service-mesh sidecar that terminates
HTTP/2, nginx `grpc_pass` as observed below), is
**not supported**: it
may cause repeated heartbeat rejection or share
gateway-side connections across agents, removing the per-agent connection separation
this check requires. It can spread one agent's calls over several
connections, which shows up as connection mismatches (the `connection_mismatch=`
count in the gateway summary log line; the counter is
`yuzu_gw_heartbeat_session_mismatch_total`) and repeated re-registration, and it
removes the per-agent separation the check relies on. The gateway also caps the
agent sessions one connection may hold (`max_sessions_per_connection`, default 8;
see "Per-connection session cap" under Configuration). See
[Security Hardening](security-hardening.md#gateway-tls-if-you-deploy-the-erlang-gateway).

**Multi-node gateways.** The check reads node-local state, so for the life of a session
the `Register`, `Subscribe`, `Heartbeat` and `ReportInventory` calls of one agent must reach the same
gateway node on one connection: use per-connection sticky L4 and do not balance
per RPC. An agent that re-registers on a new connection (for example after a failover
to another node) mints a new session, which is compatible with this rule. Multi-node
behaviour is not tested with a real agent (a two-node registry unit test exists).

**Agent reconnect and failover.** The agent has one `--server` address and one channel,
and re-registers on a new session after every lost `Subscribe` stream. When its gateway
node dies it therefore reaches a surviving node only if that address leads to one: an L4
virtual IP or balancer in front of the nodes, or a DNS name with one address per node. At
the gRPC layer the second form was seen (a one-off check, no retained record) to move to the
surviving address within about a second of the connected one dying, with two test servers
behind one multi-address name and the agent's channel settings; it was not measured with a
real agent, real TLS or a silent network partition. A dead peer that sends nothing is found
by the 60 s keepalive ping plus its 20 s timeout, which is a worst case of about 80 s derived
from those two settings, not an observed figure. Plan for these requirements:

- **Certificates.** The agent checks the gateway certificate against the name in `--server`
  and has no override, so every node's certificate must carry that name or address as a
  subject alternative name. `--cert-san` adds names to the server's auto-generated default
  certificates only; certificates you supply yourself must carry the name already.
- **Reconnect timing.** After a lost `Subscribe` stream each retry waits a random whole
  number of seconds between 1 s and three times the agent's previous wait, at most 300 s
  (decorrelated jitter, #5990); the wait returns to the start after a successful `Register`.
  The first retry is 1 to 3 s, so about a third of a failed node's agents land in each of
  three one-second steps; later retries spread wider, so the agents of a failed node return
  in flatter bursts rather than all at once. In a long outage an agent retries about twice
  as often as it did with the old fixed 2, 4, 8 ... 256 s waits (about 28 attempts in 30
  minutes against 13, and a mean wait of about 135 s once settled, against 256 s); these
  figures come from a simulation, not a fleet measurement. The average return after an
  outage is usually sooner, but the slowest 1% of agents can wait longer than before
  (simulated for outages of 30 to 600 s: about 285 s against 250 s). A gateway that refuses
  a `Register` because it is busy can ask for a longer wait (see "Upstream call permits"),
  which the same 300 s ceiling bounds. The 300 s ceiling is
  the wait only; one attempt can then take up to 30 s (the Register deadline). A restarted
  agent connects at once with no wait, and the heartbeat-driven re-registration cooldown is
  unchanged and not randomised. Survivors absorb the returning share at the registration
  rates and limits described under the gateway's upstream admission settings
  (`upstream_register_concurrency`, `upstream_register_queue_max`); plan N-1 capacity against
  these limits, and watch `yuzu_gw_agents_connected_total` and `yuzu_gw_upstream_permits_waiting`.
- **Quarantine.** A quarantined agent can reach only the server addresses it resolved at
  startup (this is deliberate: a compromised host's DNS must not decide what survives
  containment). Use addresses that stay the same (a virtual IP or fixed node addresses) for
  gateway-fronted fleets; if the addresses behind the name change, a quarantined agent
  cannot reach any node and cannot be released remotely.
- **Management address.** The server reaches a gateway cluster's management plane (`:50063`) through one address, `--gateway-command-addr`. With several gateway nodes and that address naming one node, killing that node left the whole fleet undispatchable in two HA WS-13 spike runs although every agent had re-attached (a later control run designed to change only the address delivered commands to agents on surviving gateways with the address behind a VIP; one host, small numbers, #7051). Use the shape the spike exercised: one address in front of all the gateway nodes that passes TCP through without terminating TLS and is reachable only from the server hosts. Every node's management certificate must carry that name, because the server checks it against the address it dials, and every node must admit the server (the same management peer settings on each). The nodes must be clustered. Spike finding 10: some commands to re-attached agents were accepted and never delivered behind that address. A repeat (12 valid runs, one host, `docs/ha-spikes/ws13-0-f10-lost-command-repeat.md`) saw this only when the server's management connection happened to be held by the gateway node that was faulted (0 of 10 re-attached probes delivered in 5 runs, against 14 of 14 in 7 runs where it was not); placement was observed, not manipulated, and the mechanism was not shown, so treat finding 10 as open (#7051). A multi-address DNS name was not tried. The server's management channel now sends an HTTP/2 keepalive ping every 30 s, idle or not, and treats the node as down if it is not answered within 10 s (about 40 s to detect a node that stops answering without closing the connection); before this, such a node held every forward to its 300 s deadline. This is expected from the code, with a unit test that the keepalive arguments reach the channel-creation call (the last call into gRPC is checked by inspection), and has not been measured against a real silent-drop fault; a forward that fails this way after it was sent is not re-sent: the agents that had not answered are resolved `gateway_unavailable` (the command may have run on them); only a connection that never became ready is retried (3 attempts), because then nothing was sent, and those agents are resolved `gateway_unreachable` (not delivered). One unreachable cluster does not hold the server's forwarding workers: at most one worker per connection waits for it while the other clusters' commands go ahead, and for 15 s after a failed wait that cluster's further commands are resolved `gateway_unreachable` at once instead of waiting again; the first command after that tries the connection again. It adds no second address and no failover: surviving a dead node still depends on the one address resolving to a live node. The alert `YuzuGatewayForwardUnavailable` fires when `yuzu_server_gateway_forward_total{status="unavailable"}` rises (10 minutes, held 2 minutes): a command was not confirmed delivered, and a missed scheduled occurrence is not retried, so check the management address and the nodes behind it. A stored quarantine is re-driven by the quarantine reconciler (by code reading, not tested against a dead node), which runs only on the current leader server and only once that server's address reaches a live node; it also re-drives a pending release after a status read, and if the device still shows contained once the address is healthy you re-issue the release by hand. A gateway restart that coincides with a dispatch can fire the alert, and it clears about 10 minutes after the last failure. A quiet alert is not evidence of delivery: it does not cover a command that was accepted and then never delivered (spike finding 10), and an occurrence in about the first 10 minutes after the server starts may be missed. Decision (HA WS-13 slice 13.7, #7062): the supported shape is one name in front of all the gateway nodes, and a list of addresses in `--gateway-command-addr` is deferred until a spike measures it.
- **A node that is up but has lost its server.** Failover does not cover this case. From
  the sources, the gateway acknowledges proxied heartbeats from its own node-local state
  whatever the state of its upstream (an unknown session gets `NOT_FOUND`), and the agent
  re-registers only on `NOT_FOUND` or `UNAUTHENTICATED`, so the agent sees every heartbeat
  succeed and its keepalives to the gateway stay healthy. It would stay on that node while
  the server's 90 s route lease expires, and the agent may stop being dispatchable. Failover does not
  repair this and the usual signals do not show it: in the HA WS-13 spike, on a quiet single-host
  fleet, `/readyz` stayed 200 and the circuit breaker never opened in 400 s, and on one server replica
  every dispatch probe was still delivered, so a probe does not rule it out either. Expected from
  the code, not yet measured: `yuzu_gw_upstream_rpc_errors_total{rpc_name="batch_heartbeat"}` rising (about once
  a second if the server refuses connections, about once every 6 s if the path silently drops them; with several upstream endpoints a half-open replica adds about one probe error per 10 to 30 s) and the
  gateway log line `BatchHeartbeat failed`; the same counter rises when the server itself is down, so
  compare gateways. The agent log will not show it. First restore the node's path to the server: in the spike
  agents were routable again 2 to 6 s after the path returned. If that cannot be done soon and other gateway nodes can take
  its agents, stopping the node so they re-register through the survivors is the action reasoned from the code; it was not
  tried for this fault. Do it only if the counter rises on that node alone (a rise on every gateway means the server is the
  problem), keep the node stopped, and confirm its agents are routable through a survivor. It disconnects every agent on
  the node (agents older than 0.15.0 may wedge), and on a one-gateway deployment it takes the whole fleet offline. Whether a quarantine or
  other protective action issued in this state reaches the endpoint has not been measured. The consequence for
  dispatch on two server replicas was measured once, on one two-replica rig with a quiet fleet of 60 agents
  (3 fault runs): the agent stayed dispatchable through the replica that held its session and was refused through
  the other from the +120 s probe round (it was delivered at +60 s) after the fault until the path returned
  ([the slice 13.6 record](../ha-spikes/ws13-6-two-replica-probe.md)). That is evidence for that rig only: a second
  server replica is not supported, and whether this moves inside the safe-to-scale gate is for the project lead
  (ADR-2002 section 7, "Decided 2026-11-04").
- **Agents older than 0.15.0** may wedge in their reconnect path and need a restart (see
  [Heartbeat admission](#heartbeat-admission)).

*Observed in testing.* The first two results are from a real C++ agent against a
plaintext gateway listener, two agents per run; the last two are 50 agents against a TLS
agent listener (OKD 4.21 and HAProxy 3.2.25, details below):

- Behind an HTTP/2-terminating proxy (nginx `grpc_pass`, two agents), every heartbeat was
  rejected as a connection mismatch: the mismatch counter rose and nothing reached
  the server. The agents still enrolled and still received commands over their
  `Subscribe` streams, and they re-registered on their back-off ladder (2 s doubling
  to a 300 s cap). The server's online count for the two agents flickered between 2,
  1 and 0. In this observed nginx case the topology therefore fails loudly in the
  counters and the gateway summary log, not silently; that is one two-agent test, not
  a guarantee for every HTTP/2-terminating proxy.
- Behind an L4 TCP forwarder (nginx `stream`), there were zero rejections.
- Behind HAProxy 3.2.25 (default settings, and with `http-reuse never`) and behind the
  OKD 4.21 router (HAProxy 2.8), 50 agents for ten minutes or more each, the mismatch
  counter stayed at 0 and every agent attributed its real address. HAProxy documents
  `safe` as reserving a backend connection to the session once it has carried a
  stream, which matches what was measured. See
  [Keeping each agent on one backend connection](#keeping-each-agent-on-one-backend-connection).
- Behind HAProxy 3.2.25 in `mode tcp` with `send-proxy-v2` to a `proxy_protocol` listener,
  50 agents for ten minutes, the mismatch counter stayed at 0, the zero-valued `no_claim`
  and `bad_claim` counters stayed at 0, and every agent attributed its real address. A
  forged PROXY header sent by a client that reached the listener directly (not a listed
  `source`) was ignored and counted as `untrusted_source`; a client that sent no header was
  closed after about a second. This is the measured stand-in for an F5 iRule, which was not
  tested.
- A multiplexing HTTP/2 proxy with upstream keepalive other than those was **not tested**.

The agent-facing message is the same `unknown session` for every reason (this is
deliberate, see above), so the agent log cannot tell the reasons apart. Diagnose from
the counters and the gateway summary log line, not from the agent log.

**Connection drain.** Two different things are described here, and only the first was
measured on the previous stack.

*Measured on the previous (grpcbox) stack, before the Cowboy listeners.* That server
closed a connection as soon as it sent `GOAWAY`, so a `Subscribe` stream and its binding
ended with the connection and there was no drain period. A heartbeat that reached the
gateway on a different connection while the old `Subscribe` was still bound was rejected
(`NOT_FOUND`, connection mismatch), and an agent with the reconnect fix recovered by
re-registering. With the real C++ agent (a build from the branch tree) a graceful `GOAWAY`
injected by the tester on the gateway-side connection (the gateway itself did not send one)
moved the agent's next heartbeat to a new connection: the mismatch counter rose by one, the
agent logged `(#1894)` and re-registered 16 s after the `GOAWAY`, and acked heartbeats
resumed about 30 s later. An abrupt close of just that agent's connection made it
re-register in 9 s with the counters unchanged. A graceful gateway SIGTERM and restart
(observed twice) showed the branch agent reconnecting in about 11 to 12 s with no
rejections; in the second run the released agents tested (v0.14.0-rc6, v0.13.0, v0.12.0,
default settings) did not notice the lost `Subscribe` stream across that restart, their
heartbeats got `NOT_FOUND`, and rc6 and v0.13.0 then wedged as described above (restart
them). A `GOAWAY` originating from the gateway on its own was not observed.

*On the Cowboy listeners.* Read from the Cowboy 2.21.0 source (`cowboy_http2.erl`, `initiate_closing/2`, `closing/2`, `terminate/2` and `loop/2`, re-read in full against 2.21.0), not
measured: when the listener's supervisor stops its connection processes (a gateway stop,
or a listener restart), each HTTP/2 connection sends a first `GOAWAY` with last stream id
2^31-1 and `NO_ERROR`, waits `goaway_initial_timeout` (1 s), sends a second `GOAWAY` with
the real last stream id, and, if streams are still open (a `Subscribe` stream always is),
waits up to `goaway_complete_timeout` (3 s) before closing. The two options are not set by
the gateway, so these are Cowboy's defaults. When the connection finally closes, Cowboy shuts the
socket's write side, then sets `{linger, {true, 0}}` on the socket, then waits up to
`linger_timeout` (1 s) for the peer; the close then releases the socket with a reset and discards
unsent data; what an
agent sees from that was not measured. The listeners are the last children of the
supervision tree, so they stop first. The gateway's own 10 s wait for in-flight commands
(`drain_pending`, in `yuzu_gw_app:stop/1`) runs after the tree is down (INFERRED from OTP,
which calls `stop/1` after the application's processes have stopped), so it does not hold
the listeners open. What an agent does with that `GOAWAY` was not measured on this stack.
The only restart measured on it is one gateway pod rollout on OKD with 50 agents (the
`yuzu-agent-chisel:0.14.1` image, default settings, agents connected directly): the agent
count fell as the old pod terminated and all 50 were back on the new gateway 58 s after the
rollout began, pod start included. The same rollout on the previous stack, with the same
agents, was still at 0 agents after 405 s. One run each; the difference is not explained.

**Observability.** Rejections are counted by two families (see
[Available Metrics](#available-metrics)): `yuzu_gw_heartbeat_rejected_total{reason}`
for a heartbeat with no usable binding, and
`yuzu_gw_heartbeat_session_mismatch_total{event="security"}` for a held session whose
heartbeat arrived on a different connection. Every series is created at 0 at gateway
start, and the counters reset when the gateway restarts (use `increase()` in
queries). There is no per-heartbeat log line. Rejections are folded into one summary
line at `info` level, written for the first rejection and then at most once per
`telemetry_gauge_interval_ms` (10 s by default), for example
`Heartbeat admission rejected heartbeats since the last summary: unknown_session=3, connection_mismatch=1`.
It carries reason names and counts only, never a session id. The line is written only
when a rejection arrives, so counts that trail the last line wait for the next
rejection and the line can lag the counters; the counters are authoritative. The rate
limit is one state shared by all concurrent rejections (it is created at gateway
start, after telemetry setup and before the gateway supervision tree starts; the
listeners are that tree's last children, so they start after it), so in initialized operation a burst of simultaneous first rejections produces one line; a heartbeat before the state exists can race with other lazy initializations and may produce an extra line. At startup the
gateway logs `Heartbeat admission is connection-bound: a heartbeat is admitted only on the connection that opened its session`. No alert rule ships for these series. The
rejected heartbeat has no resolved principal, so there is no audit row, only the
counters and the summary line.

**Reading the counters.**

- Symptom first: agents re-register every few minutes, or the server's online count
  flickers. Check `yuzu_gw_heartbeat_session_mismatch_total` and the
  `connection_mismatch=` count in the summary log line, then check the proxy topology
  between the agents and `:50051`; use L4 or TLS passthrough. Do not rely on the online
  count alone: in rig run 4, agents that stayed rejected (observed with v0.12.0) and agents that had been killed were still
  counted online by the server's `/health` `agents.online`, so diagnose that case from the
  rejection counters, the gateway summary log, the agent log and heartbeat freshness. The
  online count flickering was observed only in the run behind an HTTP/2-terminating proxy.
- `yuzu_gw_heartbeat_session_mismatch_total` that keeps rising for more than about
  15 minutes (a rule of thumb, not a measured value) points to a topology that breaks
  one connection per agent (an HTTP/2-terminating proxy, or similar). A rise of
  one per affected agent is expected when an agent's connection is replaced while its
  session is still held (observed with an injected GOAWAY, a test-only trigger; not
  observed with an abrupt close or a gateway restart, where the counter stayed
  unchanged).
- `yuzu_gw_heartbeat_rejected_total{reason="unknown_session"}` rises by about one per
  agent after a gateway registry restart. Observed: after killing the registry process
  with 4 agents attached the counter rose by 4, and all 4 agents were admitted again
  within about 25 s (a four-agent run; observed with agents built from the branch tree,
  which includes the #2182 fix). Over four later registry kills with one branch agent,
  that agent was admitted again 17 to 37 s after each kill. The released v0.13.0
  and v0.14.0-rc6 agents wedge with default settings and v0.12.0 only logs the
  rejection (see Heartbeat admission above); restart such an agent. It is also expected
  to rise around a node failover, but that was not observed in testing (multi-node was
  not tested).
- `yuzu_gw_heartbeat_rejected_total{reason="no_connection"}` rises when the call, or
  the session it names, has no connection key to compare. Not observed in testing. Its
  possible causes are a registration path that carries no connection key, or a
  regression in the connection accessor (`yuzu_gw_conn:key_from_ctx/1` and
  `key_from_stream/1` return `undefined` when the call carries no connection). The
  decision is in `gateway/apps/yuzu_gw/src/yuzu_gw_heartbeat_admission.erl`.
- `yuzu_gw_heartbeat_rejected_total{reason="registry_unavailable"}` stays at 0 on a
  gateway that was restarted to deploy this change. A non-zero value means the session
  index table was missing when a heartbeat arrived (new code loaded into a running
  node, or the registry process was down); `/readyz` reports it (see Upgrading
  below).

Agents behind a topology that breaks the one-connection-per-agent assumption back off
from 2 s up to 300 s between re-registrations, but this does not bound the load in
every case. An admitted heartbeat resets the agent's back-off streak (observed), so a
topology with only partial affinity, where an occasional heartbeat does land on the
right connection, would be expected to keep retries frequent (inferred, not tested);
and each retry is a registration through the gateway to the server. The back-off was
observed with two agents only, and no storm test was run at fleet scale.

**Health probes.** The shipped container healthchecks use `/healthz` (liveness).
`/readyz` also reports `sessions_index` and answers 503 while the table is missing, so
a load balancer that should drain such a node must probe `:8081/readyz`.

**Rolling upgrades.** Restart one gateway node at a time behind an L4 balancer. Agents
on a restarted node reconnect and re-register on their back-off (agents with the reconnect
fix; released agents may need a restart, see [Heartbeat admission](#heartbeat-admission)).
Multi-node behaviour
is not tested.

**Hot code loading is unsupported.** Never run `l(yuzu_gw_agent)` or `code:load_file` on a live
gateway node: a raw load can crash agent owners or leave a malformed registry row. A build starts
by restarting the node, which disconnects its agents.

**Upgrading.** A rejected agent re-registers on its own only in a build that includes
the #2182 fix, or with `--no-auto-update` on v0.13.0 and v0.14.0-rc6 (see Heartbeat
admission): upgrade the agents first, then the gateway, with 0.15.0 or later, which includes the fix.
Until the agents are upgraded, restart an agent that stays rejected (restarting the agent service
re-registers it). Agents that do not connect through the gateway are not affected. Deploy this
change with a **gateway restart**. The session index is a
new in-memory table created when the gateway registry starts, and hot code upgrade
is not supported for this change. New code loaded into a running node has no index
table (a unit test exercises this by deleting the table inside the registry; a real
hot code load was not run): the registry process survives and keeps its routing rows
and process groups, logs one warning, and every heartbeat on that node is rejected as
`registry_unavailable` until the node is restarted. `/readyz` reports the table as
`sessions_index` and answers 503 `not_ready` while it is missing. The table is
protected: only the registry process writes it. After a restart agents with the
reconnect fix reconnect, register and subscribe again, and their sessions are bound to the new
connections (released agents may need a restart, see [Heartbeat admission](#heartbeat-admission)).

**Rollback.** Redeploy the previous gateway release. The only new state is the in-memory
session index, and there is no wire, agent or server change, so nothing needs migrating;
agents re-register on their own (released agents may need a restart, see
[Heartbeat admission](#heartbeat-admission)), and a rollback removes the connection
check. This is derived from the change and was not run.

**Tested configurations** (observed, with the rejection counters at 0): a real C++ agent over one-way TLS (it enrolled one-way, received a per-agent
certificate and then presented its client certificate; the listener does not require one; a second agent ran steady one-way TLS;
the counters stayed at 0 through gateway, agent and server restarts; the listener
advertises `h2` through NPN only and the agent connects without an ALPN error), a
Windows agent (about 25 minutes, plaintext), the released agents v0.13.0 and
v0.14.0-rc6 (plaintext), a 31-minute soak with 4 agents plus a run with 25 extra
agents, and non-default agent heartbeat intervals. A later plaintext run on the final
gateway code covered a clean boot (`/readyz` 200 with `sessions_index`, both counter
families at 0), a 6 minute 23 s steady run of a branch agent at the default heartbeat interval, a heartbeat
for a held session sent from a second connection (`NOT_FOUND`, mismatch counter 0 to 1,
nothing buffered), registry kills, graceful gateway restarts, an injected `GOAWAY` and an
abrupt connection close, with the released agents v0.14.0-rc6, v0.13.0 and v0.12.0 (see
Heartbeat admission and Connection drain for the results).

**Not tested with a real agent:** a multi-node gateway (a two-node registry unit test,
`yuzu_gw_registry_multinode_tests`, exists), and a listener that requires client
certificates (a test-client mutual TLS leg exists in
`yuzu_gw_heartbeat_conn_rpc_tests`; the shipped listener does not require client
certificates). **Not tested at all:** a multiplexing HTTP/2 proxy with upstream
keepalive, Windows service mode, a macOS agent, fleet-scale storms, a real hot code
load, TLS in the final-code rig run, and a real C++ agent across a `GOAWAY` that the
gateway itself originates (only an injected one was run).

The first rig runs used gateway commit `1c145d78a` (the first run, plaintext, ran on
`2e884bb9b`, which differs from it only in tests and docs). Later fix
commits were covered by the eunit suite only until a plaintext rig run (rig run 4) at `1e9c9784d`
exercised the final gateway source, the boot path included: `605f117d2`
(index guard), `3431d20ea` (`/readyz` `sessions_index`) and `026830cd9` (summary log
state created at boot), the round-2 code commits `e139c5e86` (boot test and two
source comments), `9ad473534` (counter HELP wording), `942fe5770` and `c2d040a66`
(test changes) and `ab3986ec1` (comments), and the round-3 code commit `21125cc3b` (a source
comment, the `yuzu_gw_heartbeat_rejected_total` HELP text and tests). The commits after
`1e9c9784d` (`050703fcc`, `e3c9989b4`, `b19e4d818`, `b497ead98` and later documentation, test and CI
commits) change tests, documentation, HELP text and the `ci.yml` environment only, and were not run on a rig. At `ab3986ec1` the fix agents ran eunit (401 of 401,
three times from a fresh build) and dialyzer (clean); these were not rig runs. The per-run record is in
[the evidence record](../security-reviews/gateway-heartbeat-connection-binding-2026-10-03.md).

### Subscribe Stream Proxy

The gateway owns the agent's Subscribe bidi stream. When an operator sends a
command via `SendCommand`, the `yuzu_gw_router` fans it out to the target
agent processes, which write to their respective streams. Responses flow back
through the agent process mailbox to the router and are aggregated for the
operator.

The router clamps the `timeout_seconds` of a `SendCommand` request to 1 to 3600
seconds. A missing, non-positive or non-integer value uses the application env key
`default_command_timeout_s` (valid 1 to 3600), and 300 seconds when that key is
unset or invalid. The key is read by the router each time a command arrives with no
timeout of its own, and an invalid value logs at most one warning per minute per
router process (a restarted router can warn again at once). A `SendCommand` that arrives on the management API while the
router process is unavailable (for example during its restart) is answered with
gRPC `UNAVAILABLE` (14); it used to be answered `INTERNAL`. The warning in the
gateway log is the existing safe-call limiter's warning, at most one per second per
called process, and names only the class of the failure (`noproc`, `timeout` or
`other`); it is not a new warning. A registry that is unavailable during a
`Register` is still answered `INTERNAL` (13). A negative timeout used to crash the router, and the crash report
printed the command request including its parameters (OBSERVED by a security
review probe with the real application and a marker value, not on a rig); see the
crash report entry under "Known limits".

One `SendCommand` stream carries the answers of every agent in the request (up
to 1000 agent ids per request from the server), so one agent's answer never
ends the stream for the others:

- **An answer too large to forward.** The gateway never sends a
  `SendCommandResponse` that encodes to more than 4,194,304 bytes (gRPC's
  default receive limit, the limit a server that has not raised its
  management-channel receive limit enforces; one larger message would end the
  whole stream `RESOURCE_EXHAUSTED`). An agent can produce such a frame, because
  the agent listener admits a `CommandResponse` of up to its `max_message_bytes`
  (4 MiB) and wrapping it adds the agent id. Such a frame, and a frame that
  cannot be encoded at all (a string field that is not UTF-8), is replaced by a
  `FAILURE` for that agent with exit code -1, the request's command id, and the
  output and error code `frame_too_large` (or `frame_unencodable`). That
  `FAILURE` is the agent's terminal answer on the stream even when the frame it
  replaced was a `RUNNING` one: the agent's later frames for the request are
  dropped, so the server sees exactly one terminal for it. The other agents'
  answers are unaffected. The gateway logs one warning per affected
  `SendCommand` with the counts.
- **Every dispatch is answered.** An agent that is still connecting answers
  `not_connected`, and one whose process is stopping answers
  `agent_disconnected`. Each of these counts as the agent's terminal, so the
  stream ends when every other agent has answered rather than at the request's
  timeout. An agent id listed twice in one request is sent the command once.
- **A re-sent command joins the one already running.** The server re-sends a
  command with the same command id when it cannot be sure the first send
  arrived, for example after a failover. If that command is still running on
  the agent, the gateway does not send it to the agent again. It adds the new
  request as another waiter: every waiter gets each answer frame from the
  moment it joined, and its own end of stream. This holds when the request
  that first sent the command has already gone. One command id can have at
  most 8 live waiters. A request past that limit gets a `duplicate_command_id`
  failure, which the server records as undetermined (the command may have run)
  and replaces with the agent's answer when that arrives.
- **A server crash loses the commands it had not yet forwarded.** The server
  queues forwarding calls in memory. If its process is killed rather than
  stopped (SIGKILL, an out-of-memory kill, a host failure), the commands still
  queued were never sent to the gateway and are not sent after the restart:
  their executions stay running with no answer. After an unplanned server
  restart, dispatch those commands again. This is an accepted limit of this
  release (upgrading.md, "commands to gateway-connected agents are forwarded
  in batches").

### Inventory Proxy

Full inventory reports from agents are forwarded to the C++ server via
`ProxyInventory` for storage and querying.

### Stream Status Notification

When an agent's Subscribe stream connects or disconnects at the gateway, a
`NotifyStreamStatus` RPC informs the C++ server so it can update its
connectivity records.

A notification is held, not dropped, when it cannot be sent at once (#4632).
Each one goes into a bounded pending store in the upstream client, and a drain
step sends the held entries first in first out, at most 10 at a time, each on
its own worker so the upstream client never waits on one. A notification is held
while 10 are already in flight and while the upstream circuit breaker is open or
half open. (Read from the code: INFERRED, not measured on a rig; the measured
runs are marked below.)

- **Keys.** The store is keyed by agent id, session id and stream home id. A
  newer notification for a key that is already held replaces the held one and
  keeps its place in the queue, so a `CONNECTED` followed by a `DISCONNECTED` for
  one session sends only the `DISCONNECTED`, and an identical repeated
  `CONNECTED` is sent once. The exception is the key of a half open probe that is
  out: that key is no longer held, so a newer notification for it is held in the
  probe's reserved slot and supersedes the probe's older notification if the probe
  fails (see Probe and Cap). Two sessions of one agent are two keys and both are
  kept. Replacements are counted in `yuzu_gw_upstream_notify_coalesced_total`.
- **Probe.** While the breaker is half open exactly one held notification is
  sent, as the probe, and nothing else is sent from the store while it is out.
  That rule holds in the half open state only: if a call-path RPC closes the
  breaker while the probe is still out, the drain resumes at once (INFERRED from
  the code). If the probe succeeds the breaker closes, the registration replay of
  every agent the node holds starts (OBSERVED on a rig), and the rest drain first
  in first out; if it fails the breaker opens again with a doubled backoff and the
  probe's notification goes back to the head of the queue, unless a newer
  notification for the same key is held by then: the newer one supersedes it
  (counted in `yuzu_gw_upstream_notify_coalesced_total`). The one exception is
  a probe whose request cannot be encoded inside the gateway: that does not
  move the breaker, and the notification is evicted instead of requeued (see
  Known limits). A successful probe proves only the notification path, which on
  the server is an in-memory session lookup: a server whose registration path is
  failing can still accept the probe (INFERRED from the code, not run). A probe
  result that arrives after the breaker has moved on to a later half-open period
  does not change the breaker. The probe has a deadline of its own, owned by the
  gateway: `notify_probe_timeout_ms` (default 15000 ms, see "Upstream client
  tuning"). A probe worker that has not reported by then is killed and the probe
  fails like any failed probe: its notification goes back to the head of the
  queue (a newer notification for the same key still supersedes it), the breaker
  opens again with the doubled backoff, and the next half-open cycle sends a new
  probe. One WARN is logged per timeout (see the log table). Behind it sit the
  upstream client's own bounds (`yuzu_grpc_client`: a connect timeout, TCP and TLS each,
  5000 ms by default, and a per-call timeout of 5000 ms that includes the connection wait),
  which usually end an unresponsive probe first. The 5 to 10 seconds per half-open cycle
  that was observed against an unresponsive upstream, and the 20 to 25 second serial
  sum, were measured on the previous client (grpcbox) and have not been re-measured
  on this one. Those bounds can be removed (an endpoint `connect_timeout` set to
  `infinity`, which no shipped configuration does, or a connection process blocked in
  initialisation); the gateway's deadline does not depend on them. The default sits above the client's default bounds; a `did not answer` WARN that repeats while the server is healthy points at raising `notify_probe_timeout_ms`, and a value below about 5000 kills probes that would have answered (a killed probe is requeued, so delivery stays at least once). The deadline was exercised in
  unit tests with a mocked client, not against a real unresponsive upstream on a
  rig. It covers the notification probe only: a proxied `ProxyRegister` or
  `ProxyInventory` is bounded by its caller's deadline and a replay by
  `upstream_rpc_timeout_ms`. Without the probe, held notifications could sit
  indefinitely after the server recovers, because a disconnected session produces
  no heartbeat to trigger a replay. A probe that timed out may still have reached
  the server, and its notification is sent again after the requeue, so delivery of
  a probe notification is at least once. OBSERVED on a rig: when the frozen server
  was resumed after two timed-out probes, the same `DISCONNECTED` reached it three
  times and the server counted one `deregister` `session_mismatch` and one
  `unknown_session` for the extra copies, with no error and no change to the
  final state. With five failed probes in a row the same `DISCONNECTED` reached
  the server six times. A held `CONNECTED` used as the probe was also delivered
  twice (the timed-out copy executed when the frozen server resumed, then the
  resend) and changed no server desync counter; all 300 agents ended routable.
- **Cap.** `notify_pending_max` bounds the number of held keys, not agents (#5695).
  Its default is three per connection the agent listeners admit (the sum of their
  `limits.max_connections`), and at least 15,000; the shipped `sys.config.prod`
  sets 180,000 for its 60,000 connections. Why three: a server that is down lets
  no agent get a new session, so an outage holds at most one `DISCONNECTED` per
  agent; a server that is up but slow lets an agent that flaps register again,
  which holds its old session's `DISCONNECTED` and its new session's `CONNECTED`,
  two per agent for one flap of the whole fleet; the third leaves room for a
  second flap. Each send in flight (the half open probe included) still counts
  toward the cap, because its notification comes back if the send fails: a new
  key is admitted only while the held keys plus the sends in flight stay below
  the cap. A newer notification for a key that is in flight is never refused at
  the cap: it replaces what would come back. Memory: about 0.9 KB per held key
  (855 bytes measured with 100,000 synthetic notifications), so 180,000 is a
  ceiling of about 160 MB, reached only with that many keys held.
- **When the store is full** (#5695). A `DISCONNECTED` evicts the oldest held
  `CONNECTED` and is held in its place (counted in
  `yuzu_gw_upstream_notify_lost_total{event="connected",reason="evicted"}`). A
  `CONNECTED`, or a `DISCONNECTED` when no `CONNECTED` is held, is refused
  (`yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}` and
  `yuzu_gw_upstream_notify_lost_total{reason="at_capacity"}` by event). The two
  losses are not alike, and neither is put right by the heartbeat verdict: the
  server already knows the session, so it never lists it as unknown. A lost
  `CONNECTED` leaves a live agent that the server cannot dispatch to; the gateway
  puts it right itself: the loss arms a full registration replay, run once the
  breaker is closed and the store has drained below half, and every agent
  re-sends its `CONNECTED` after its adopted replay (counted in
  `yuzu_gw_registration_replay_triggered_total{trigger="notify_loss"}`). A lost
  `DISCONNECTED` leaves the server listing a session as online until that agent
  registers again, which nothing on the gateway can repair; that is why it is
  the one kept.
- **Failed sends are retried** (#5695). A send that fails is held again at the
  head of the store and retried (`yuzu_gw_upstream_notify_requeued_total`), in any
  breaker state. While the breaker is closed each failure counts against it, so a
  server that keeps failing gets at most the failure threshold (5) of retries
  before the breaker opens and the half open probe takes over. A notification the
  server answers as a bad request, or one that cannot be encoded, is not retried
  (`notify_lost_total{reason="rejected"}`), nor is one whose worker died without a
  result (`reason="crashed"`).
- **Order.** A notification whose key has a send in flight waits until that send
  has finished, so a `CONNECTED` and the `DISCONNECTED` after it for one session
  cannot reach the server the other way round.
- **High-water mark.** `yuzu_gw_upstream_notify_pending_hwm` is the most keys held
  at once over the last one to two minutes, so a spike between two scrapes is
  seen; `yuzu_gw_upstream_notify_pending_max` is the cap in force.
- **Peer address.** The peer address of a notification is the agent's
  `:authority` header (or `x-forwarded-for`), so the agent controls every byte of
  it. The gateway sanitises it where the `Register` call reads it and again where
  the notification is admitted to the store: a value that is not valid UTF-8
  becomes `invalid`, and a longer one is cut to 255 bytes at a character
  boundary. The sanitised value is the one kept in the pending registration, in
  the per-agent process, in the `Agent <id> connected from <address>` log line and in the
  `peer_addr` of the notification, which is how the gateway sends it to the server.
  The sanitised value is not sent in the registration request to the server
  (`ProxyRegister` forwards the agent's `RegisterRequest` as received). A legitimate DNS name with a port can reach about 259
  bytes in the pathological maximum and would be cut: cosmetic, because the field
  is informational (an audit trail value) (INFERRED from the code). The
  `Agent <id> connected from <address>` line is a log copy only: it cuts the agent
  id and the address to 128 bytes each and replaces control characters with `?`
  (`log_text`), whereas the value that is kept and sent is the sanitised one of up
  to 255 bytes.
- **Volatile.** The pending store is memory only. It is lost when the upstream
  client process restarts, and when the gateway stops except for what a planned
  stop sends before it goes (see Planned stop); a crash or a kill sends nothing.
  Failed sends are retried while the process runs, as described above: a
  returned RPC error puts the notification back at the head of the store, a
  notification the server rejects as a bad request or that cannot be encoded is
  counted lost (`reason="rejected"`; a probe that cannot be encoded is evicted,
  see Known limits), and one whose worker died without a result is counted lost
  (`reason="crashed"`). The gauges `yuzu_gw_upstream_notify_pending` and
  `yuzu_gw_upstream_notify_inflight` report the held keys and the tracked workers
  of the current upstream client process only.

#### When the server does not record a notification

The server answers `NotifyStreamStatus` with gRPC OK and a `StreamStatusAck`
whose `acknowledged` field says whether it recorded the notification. Before
NOTIFY-ACK (#5695) the gateway took every OK as delivered. An independent test
with a stub that answered every `CONNECTED` with `acknowledged=false` for 60 s,
then `true`, left 500 of 500 agents unknown to the server for the 5 minutes it
watched after the switch: one `CONNECTED` per agent, never sent again, and the
heartbeat verdict does not repair it because the server knows those sessions. The
gateway now reads the field: `acknowledged=false` means **not delivered**.

What the server means by `false` (read from `NotifyStreamStatus` in
`server/core/src/gateway_service_impl.cpp`; each case logs a WARN on the server
and counts in `yuzu_server_gateway_route_desync_total` under the outcome named, with
`op="notify_stream_status"` unless the table names another op):

| Server WARN line (start) | Outcome | Event | Kind |
|---|---|---|---|
| `NotifyStreamStatus: CONNECTED for session ... (agent ...) refused — the directory read degraded; the gateway sends the notice again and it is accepted once the directory reads` | `connected_unverified` | CONNECTED | Transient: the route store could not be read; every CONNECTED is refused while it cannot, and the gateway's resend (#5695) is accepted once it reads again |
| `NotifyStreamStatus: unknown session ... for agent ...` | `unknown_session` | both | Definitive for that session: the server lost its state or never saw the registration. For a live session the heartbeat verdict names it and the replay re-registers it |
| `NotifyStreamStatus: CONNECTED for session ... but the directory names a different session — rejecting`, or `NotifyStreamStatus: CONNECTED for session ... is no longer the currently-installed session` | `stale_connected_session` | CONNECTED | Definitive: a newer registration owns the agent |
| `NotifyStreamStatus: CONNECTED for agent ... claims cluster_id ..., which differs from this agent's already-bound cluster affinity` | `cluster_affinity_violation` (op `announce_connected`) | CONNECTED | Definitive until the cluster configuration is fixed |
| `NotifyStreamStatus: CONNECTED for agent ... presents session ... that another agent's route already holds (#5683)` | `session_held_by_other_agent` (op `announce_connected`; audit `gateway.session_held_by_other_agent`; alert `YuzuGatewaySessionHeldByOtherAgent`) | CONNECTED | Definitive while the other agent's route holds the session, but the gateway cannot tell it from the others (the answer carries no reason, #6059), so it keeps resending for as long as it holds the session (at the ordinary retry cadence for the first 15 minutes, then in the slow phase at intervals of up to 10 minutes): the WARN and the audit row repeat with each resend, and the alert stays active, until the presenting agent's session ends at the gateway or the other agent's route releases the session id. See [Forged or colliding session ids](#forged-or-colliding-session-ids) |
| `GatewayRouteStore session lookup: N session id(s) name a different agent in this replica's session map than in the directory; refused and listed for replay` | `agent_mismatch` (op `session_lookup`) | BatchHeartbeat, ProxyInventory | Self-resolving: the id is not acknowledged or ingested and the gateway replays `ProxyRegister`, which decides who holds the id (ProxyInventory refuses the report and logs its own line, `ProxyInventory: session ... names a different agent here than in the route directory; refusing`; the next BatchHeartbeat lists the id for replay). Not alerted. A persistent count means two replicas disagree about a session or the directory was edited by hand |

A failed directory write is answered `true` by this server (the write is
fail-open); a server change in review (#5961) answers it `UNAVAILABLE` instead,
which the gateway already retries as a failed send. The answer carries no reason,
so the gateway treats every `false` the same way:

- **Held and sent again.** The notification goes to a retry set beside the
  pending store, one entry per session, and is sent again after a backoff with
  decorrelated jitter: the next delay is a random value between
  `notify_unacked_retry_base_ms` (1 s) and three times the previous delay, at
  most `notify_unacked_retry_max_ms` (60 s). The first resend comes 1 to 3 s
  after the refusal; once refusals go on, the delay averages about 34 s
  (simulated), so 5,000 refused sessions cost about 150 resends a second. A
  server that starts accepting again has every refused notification within about
  a minute.
- **The circuit breaker is not touched.** A refusal is an answer, so it is not a
  failure, and the server recorded nothing, so it is not a recovery either: it
  neither opens the breaker nor clears real failures. A refused half-open probe
  leaves the breaker half open, and the next notification is probed.
- **A newer notification wins.** A `DISCONNECTED` for the session cancels a
  pending `CONNECTED` resend and is sent; the `CONNECTED` is not sent again. A
  resend already on its way is waited for, so the two still reach the server in
  order.
- **A `CONNECTED` is resent only while the gateway holds the session**, checked
  when each backoff ends. It has no time limit: a live session the server does not
  record is the failure this exists to repair.
- **A `CONNECTED` refused for 15 minutes is slowed to about every 10
  minutes.** The answer carries no reason, so a refusal the server will repeat for
  as long as the session lives (`stale_connected_session`,
  `cluster_affinity_violation`) looks the same as one it takes back seconds later.
  Once `notify_unacked_slow_after_ms` (900000, 15 minutes) has passed since a
  `CONNECTED`'s first refusal without an acknowledgement (time it spends held
  while the upstream connection is down counts too), each next resend comes 0.8 to 1 times `notify_unacked_slow_max_ms` (600 s)
  later: a fixed interval jittered down by up to 20%, so no slowed session is
  resent more than once every 8 minutes, and sessions slowed together are spread
  over 2 minutes. (Decorrelated jitter up to 600 s was not used: its floor stays
  the 1 s base, so a third of its delays would still fall below the cap, anywhere
  down to 1 s.) The threshold is time, not a number of refusals: the normal
  backoff reaches 10 refusals in as little as 33 s, so a threshold of 10
  refusals in a row, measured behind a server refusing `CONNECTED` for 60 s (a
  degraded route store) at 5,000 agents, slowed 1,512 of the 5,000 sessions and
  left them unrecorded for up to 10 minutes after the server recovered (#6077).
  15 minutes is well past a typical degraded-route-store outage, so a
  refusal that ends before then slows no one, and every session is recorded
  within the normal backoff (at most 60 s) of the recovery. The cost: a
  `CONNECTED` the server will never accept is resent at the normal backoff for
  15 minutes before it is slowed, about 150 resends a second for 5,000 such
  sessions; slowed, they cost about 9 a second. A route store unreadable for
  longer than 15 minutes can still leave a session unrecorded for up to 10
  minutes after it reads again. An acknowledgement, a newer notification for the
  session or the end of the session ends the slow phase with the entry; a later
  refusal starts the 15 minutes again, from the 1 s base. A `DISCONNECTED` is
  never slowed: its window bounds it already. This is a stopgap: the fix is a
  refusal reason in the server's answer, so the gateway can stop resending a
  definitive refusal (#6059).
- **A `DISCONNECTED` is resent for at most
  `notify_unacked_disconnected_window_ms` (120 s)**, then counted lost
  (`yuzu_gw_upstream_notify_lost_total{event="disconnected",reason="unacknowledged"}`).
  The server answers a `DISCONNECTED` `false` only for an unknown session:
  harmless when it never knew the session or already removed it, and otherwise
  the route row it would have removed stops being routable when its 90 s lease
  runs out.
- **Bounded.** Resends use at most 5 of the 10 notification slots, and new
  notifications are sent first, so a large refused population cannot hold up a
  fresh `CONNECTED` or `DISCONNECTED` (a unit test with 5,000 refused sessions,
  each refusal answered after 5 ms, saw a fresh `CONNECTED` and a fresh
  `DISCONNECTED` each delivered within 12 ms, measured with a 10 ms poll, and
  never more than 5 resends in flight). The retry set holds at most `notify_pending_max`
  sessions; a refusal past that is counted lost (`reason="unacknowledged"`).
- **Planned stop.** When the last gasp begins, a refused `CONNECTED` still
  waiting is dropped (counted `reason="shutdown"`; the session ends with the
  stop), and a refused `DISCONNECTED` still waiting is sent with the other held
  notifications. A refusal during the last gasp is not resent.
- **Volatile**, like the pending store: lost when the upstream client restarts.

Signals: `yuzu_gw_upstream_notify_unacknowledged_total{event}` counts every
`false`; `yuzu_gw_upstream_notify_unacked_keys` is the number of sessions waiting
for a resend, and `yuzu_gw_upstream_notify_unacked_slow_keys` how many of them are
in the slow phase (usually a definitive refusal: look for
`stale_connected_session`, `cluster_affinity_violation` or `session_held_by_other_agent` in
the server log);
`yuzu_gw_upstream_notify_unacked_ended_total{outcome}` says how each wait ended.
The gateway logs a WARN, at most one a second, `Server did not record the <event>
stream status notice for <agent> (acknowledged=false; refused <n> time(s) over
<ms> ms); sending it again in <ms> ms` (the count and time are since the
session's first refusal). `YuzuGatewayNotifyUnacknowledged` fires when sessions have been
waiting for 10 minutes: the server is refusing to record sessions. Read the
server log for the lines in the table above and
`yuzu_server_gateway_route_desync_total{op="notify_stream_status"}` by outcome. For
`connected_unverified`, the route store cannot be read: check PostgreSQL and the
server's pool (`yuzu_server_gateway_route_write_failed_total{op="session_lookup"}`,
`YuzuGatewayRouteWriteFailed`); the resends succeed once it reads again. For the
definitive outcomes, find the agents in the gateway WARN and look at their
registrations on the server (a newer session elsewhere, a cluster id mismatch).

Measured evidence for this behaviour (OBSERVED on a loopback rig with a
debug-built server, PostgreSQL with fsync off, on a shared host): a cold wave of
1000 simulated agents dropped 0 notifications and had 1000 routable rows
(confirmed placement and a valid lease) by the first poll after registration
ended, at most 1.2 s later; 30 real agents dropped 0, all 30 were routable and
answered a real command; in an outage with the breaker open, 10 held
`DISCONNECTED` notifications waited 55 to 59 s, then exactly one was sent as the
probe when the breaker went half open, it closed the breaker, and the other 9
followed in order, with the pending gauge back at 0 within 2 ms of the half open
transition (five runs: three with simulated agents and two with real agents). With the server kept frozen through the first two half open periods the
probe failed twice by timeout (the breaker reopened with 120 s and then 240 s
backoff, and the pending gauge dipped to 9 while the probe was out and returned
to 10), the third probe closed the breaker, and all 10 held notifications were
delivered in their original order. For contrast, the previous build dropped all 10
(`reason="circuit_open"`) in three runs of the same outage, and the server still
listed the 10 stopped agents as online about 2.6 minutes after the server resumed
(10 route rows without a lease); the fixed build left none of them online and
tombstoned their route rows. The previous build's stale
registry entries were still online 20 minutes after the server resumed; only the
route directory cleared (leases expired by 2 minutes, rows tombstoned at about 5
minutes and deleted at about 10). Other probe paths observed: the open duration
doubled and then held at the configured cap (5, 10, 20, 20 s with a 20 s cap, six
half open periods, one probe each); a probe refused by a stopped server failed in
under a millisecond and doubled the backoff; killing the probe worker produced
one reopen and the event went back to the head; and a `ProxyRegister` retry that
arrived while the probe was out drove the breaker transition, the late probe
result left the breaker alone, and the event was still requeued. The runs, their
instruments and what they did not cover are in the
[evidence record](../security-reviews/gateway-notify-pending-store-2026-10-05.md).
The statements that exactly one probe was sent, that the held entries were delivered in order
and how often each key was sent come from a temporary telemetry tracer loaded into
the gateway, which has an observer effect; the 100 ms sampler cannot resolve a 2 ms
event, and the gateway debug log has no line for a successful notification.

The same behaviour was also measured with TLS on every hop that the notification
path uses (OBSERVED on the same rig: the agent edge is one way TLS, the upstream
channel and the management channel are mutual TLS, all from the server's default
certificates, with a private certificate directory). A cold wave of 1000
simulated agents over TLS dropped 0 notifications. With the handshakes done
before the burst, 1000 rows were routable at the first poll, 0.4 to 0.5 s after the
last registration (all registered in 2.11 to 2.15 s against 1.88 to 1.93 s without
TLS; 100 ms sample peaks of 574 to 904 held keys). With the handshakes overlapping
the burst (the agents not preconnected), all 1000 registered on the first attempt
in 2.45 and 2.52 s, 1000 rows were routable 0.6 to 0.7 s after the last
registration, the sample peaks were 749 and 901, and there was no handshake error
and no acceptor crash line. 30 real agents over
TLS dropped 0, all enrolled (two `ProxyRegister` calls each, 60 in total, 30
certificates issued) and answered commands, and a 5 minute steady state logged no
warnings or errors. The breaker hold, single probe and FIFO flush, the failing
probe by timeout and the probe refused by a restarted server behaved as without
TLS; the probe that was the first caller back after a server restart paid a fresh
TLS handshake (about 5.1 ms against 1.8 ms without TLS). With an untrusted
upstream certificate authority every probe failed in about 2 ms with an
`unknown_ca` handshake error, the 10 held notifications stayed held and the
backoff doubled. A TLS handshake failure on the upstream channel is counted by
`yuzu_gw_upstream_tls_handshake_failures_total` and feeds the breaker like any
other transport error. 1000 simulated agents over TLS that each sent a
certificate signing request in the first `Register` and registered again on a new
connection with the issued certificate dropped 0 notifications, left 1000
routable rows, made 2000 `ProxyRegister` calls and got 1000 certificates, with
notifications in flight never above 10 (OBSERVED). All were registered in 4.6 to
5.8 s against 1.95 s without a signing request: a signing-request `Register` took
about 3.3 ms against 2.0 ms, and every `Register` ran one at a time in the
gateway's upstream process (before #5695; they now run in parallel under permits). The 1000 first-`Register` entries stay in the
gateway's pending registry until the bootstrap connection's dead-connection grace
clears them (about 19 s after connect, with gateway memory about 75 MB higher
meanwhile; the cause is INFERRED from the registry code and the 15 s default
grace, since the simulated agents close that connection at once). The end state
was clean: 1000 routable rows and no never-announced row left. Without a packet
capture, TLS on each hop was shown with `openssl` client probes (OBSERVED): the
agent edge is one way TLS 1.2 (a plaintext HTTP/2 preface got a TLS alert and no
HTTP/2 settings); the server's upstream port rejected a missing client
certificate and a certificate from another CA and accepted the gateway's, and it
also accepted the server's own certificate: at the TLS layer that port admits any
certificate that chains to the run's CA, so the gateway's identity is not pinned
there (the gRPC layer of that port was not probed). The management port rejected a missing or other-CA certificate, and a valid
certificate with the wrong pinned key got `UNAUTHENTICATED` with `pin_mismatch`
counted (the pin was the only way the gateway admitted the server then; see
[Authorizing the server by its identity](#authorizing-the-server-by-its-identity)). Under sustained command load over management mutual TLS, 179,081
commands to 30 real agents all reached every targeted agent with results, with 0
authentication errors and 0 handshake failures, and latency within noise of
plaintext (p50 about 29 ms at concurrency 4; at 16 the debug-build server was
the bound). Not covered: client certificates on the agent edge (the shipped edge
does not verify them), certificate rotation or expiry, multiple replicas, a
release-build server, and packet-level capture. TLS 1.3 is not offered on the agent
edge (a TLS 1.3 client was refused with a protocol-version alert, OBSERVED) and was
not tested on the management listener.

---

## GatewayUpstream Service

**Status: PARTIALLY IMPLEMENTED**

The `GatewayUpstream` service is a gRPC service exposed by the C++ server
specifically for gateway communication. It is defined in
`proto/yuzu/gateway/v1/gateway.proto`. A gateway `session_id` is resolved to
an agent against the durable route directory in Postgres (batched reads of up to
1,024 ids each on one database connection per RPC), so any core replica can
answer for it; a session the replica holds no local entry for is still ingested
and is also reported in the `BatchHeartbeat` unknown-session list below. Run
exactly one server replica until the HA safe-to-scale gate lifts
([ADR-2002](../adr/2002-high-availability-architecture.md) section 7c). With a second replica (unsupported), a `plugin_not_found` for a plugin an agent lacks is reported by a replica that does not hold the agent's session only for gateway-fronted agents, and only while the agent's route-directory row confirms it; otherwise the command is sent and the agent answers for itself (`yuzu_server_plugin_absence_confirm_total`).

### RPCs

| RPC | Request | Response | Purpose |
|---|---|---|---|
| `ProxyRegister` | `RegisterRequest` | `RegisterResponse` | Forward agent registration to control plane |
| `BatchHeartbeat` | `BatchHeartbeatRequest` | `BatchHeartbeatResponse` | Aggregated heartbeats from all agents on one gateway node |
| `ProxyInventory` | `InventoryReport` | `InventoryAck` | Forward inventory reports to storage layer |
| `NotifyStreamStatus` | `StreamStatusNotification` | `StreamStatusAck` | Inform server of agent connect/disconnect events |

### BatchHeartbeat Message

```protobuf
message BatchHeartbeatRequest {
  repeated HeartbeatRequest heartbeats = 1;
  string gateway_node = 2;
}

message BatchHeartbeatResponse {
  int32 acknowledged_count = 1;
  repeated string unknown_session_ids = 2;
  bool unknown_session_ids_truncated = 3;
}
```

`unknown_session_ids` lists the distinct session ids in the batch that the
answering server replica does not hold: ids the durable directory does not
know, and ids the directory knows but this replica holds no local session for
(for example right after a server-only restart; these are still ingested and
their leases renewed, and listing them makes the gateway replay
`ProxyRegister` so the replica rebuilds its local session). At most 4096 are
listed; empty and over-length ids are never listed. A session whose directory
read failed and that this replica holds no local session for, and a session id
that matches more than one directory row (refused as ambiguous), is neither
acknowledged nor listed.
`unknown_session_ids_truncated` is set when more than 4096 ids would be listed
(directory-unknown ids plus directory-known ids awaiting replay). A server that predates these fields and a
server with nothing unknown look the same on the wire, by design. The gateway
reads both fields on every successful `BatchHeartbeat` response: it keeps the
ids that are non-empty binaries of at most 64 bytes, de-duplicates them, passes
at most 4096 of them to the upstream client, and replays exactly the sessions it
still holds through the registration-replay drip (see
[What happens when the server restarts](#what-happens-when-the-server-restarts)).
A truncated list is counted and logged, and the omitted sessions may be reported
again by later heartbeats. An empty list, or a response without the fields (an
older server), changes nothing.

### StreamStatusNotification Message

```protobuf
message StreamStatusNotification {
  string agent_id   = 1;
  string session_id = 2;
  enum Event {
    CONNECTED    = 0;
    DISCONNECTED = 1;
  }
  Event event       = 3;
  string peer_addr  = 4;
  string gateway_node = 5;
}
```

`peer_addr` is the address the gateway attributed the agent to when it registered: a bare
IP address (see [Client addresses behind a proxy](#client-addresses-behind-a-proxy)), or
`unknown` when the listener had no observation for the registration. It used to be the
`:authority`, `x-forwarded-for` or `unknown`. The server does not read the field.

---

## Configuration

The gateway is configured via `gateway/config/sys.config`. Key settings:

```erlang
{yuzu_gw, [
    %% The agent-facing (:50051) and operator-facing (:50063) gRPC listeners
    %% are the {grpc_listeners, [...]} entries described under "gRPC listeners"
    %% below. The agent_listen_* / mgmt_listen_* keys that older configs carry
    %% are read by nothing and have no effect.

    %% No effect: no gateway code reads upstream_addr or upstream_port (the
    %% environment variables YUZU_GW_UPSTREAM_ADDR / YUZU_GW_UPSTREAM_PORT only
    %% set these two keys). The address the gateway dials is the endpoint of
    %% the default_channel in {upstream_client, ...} (see "The upstream client")
    {upstream_addr, "127.0.0.1"},
    {upstream_port, 50055},

    %% No effect either: no gateway code reads this key. The connections per
    %% endpoint are the `pool_size` option of the channel (default 1)
    {upstream_pool_size, 16},

    %% Heartbeat batching interval (ms)
    {heartbeat_batch_interval_ms, 1000},

    %% Default command timeout (seconds)
    {default_command_timeout_s, 300},

    %% Prometheus metrics HTTP port
    {prometheus_port, 9568},

    %% Agent telemetry gauge emission interval (ms); also the cadence of the
    %% heartbeat-rejection summary log line
    {telemetry_gauge_interval_ms, 10000},

    %% Consistent hash ring: virtual nodes per physical node
    {hash_ring_vnodes, 256},

    %% HA WS-4 4.1 -- the trust-zone/region cluster id this gateway belongs
    %% to; agents are pinned to one cluster (ADR-2002 §7). Stamped onto
    %% every StreamStatusNotification sent upstream so the server's
    %% routing directory can record which cluster owns an agent's live
    %% stream. Override: YUZU_GW_CLUSTER_ID
    {cluster_id, <<"default">>},

    %% HA WS-4 #4555 -- gateway multi-node cluster FORMATION (ADR-2002 §7b),
    %% distinct from cluster_id above: what to RESOLVE to find peer
    %% addresses, not the logical cluster identifier. Override:
    %% YUZU_GW_SEED_DNS_NAME
    {cluster_seed_dns_name, <<"gateway">>},

    %% Explicit peer address list; when non-empty REPLACES DNS resolution
    %% outright (never merged). Override: YUZU_GW_SEED_NODES
    %% (e.g. "10.0.0.1,10.0.0.2")
    {cluster_seed_nodes, []},

    %% Always-on redial loop interval (ms), fixed, no backoff. Override:
    %% YUZU_GW_CLUSTER_REDIAL_INTERVAL_MS
    {cluster_redial_interval_ms, 5000},

    %% Lifetime cap on distinct peer addresses ever turned into an Erlang
    %% atom (atoms are never garbage-collected) — defends against a
    %% hostile/misconfigured seed DNS name rotating through fresh
    %% addresses forever. No env override; edit sys.config directly if a
    %% real deployment's lifetime address churn needs a higher ceiling.
    {cluster_max_lifetime_addrs, 1024}
    %% ... plus {grpc_listeners, [...]}, below
]}
```

### gRPC listeners

The gateway's two listeners are served by its own gRPC layer over Cowboy/Ranch
(`yuzu_grpc_listener`). They are configured as a list of maps under
`{yuzu_gw, grpc_listeners}`, one map per listener, and are the last children of the
supervision tree. Every entry is validated before anything is bound, and the validation
is **closed**: an entry and each of its `tls`, `listen`, `http2`, `limits` and `origin`
maps may carry only the keys listed below, and any other key refuses boot. An entry
that cannot start (an unknown or legacy key, an incomplete `tls` map, an `origin` mode
with no `sources`, an `auth_fun` on a listener that serves the agent service, a service module
that lacks what its proto declares, a name or a fixed port used twice) refuses boot with
a critical log line that names the defect by a term (`legacy_keys`, `unknown_keys`,
`tls_incomplete`, `auth_fun_on_agent_listener`, `duplicate_name`, ...; the terms and what to
change for each are in the
[table in Upgrading the Gateway](upgrading.md#gateway-listeners-move-to-grpc_listeners-the-cowboy-edge--breaking)).
A config with no listeners at all (the key
unset, empty or `[]`) refuses boot too, because the gateway would otherwise start,
report healthy and accept no connection, and so does a config whose entries are all valid
but none of which **routes the AgentService** (an entry counts only if its `services` map has
the key `'yuzu.agent.v1.AgentService'`; `service_protos => [agent_pb]` with an empty
`services` does not, because nothing would answer an agent; no agent could connect and
`/readyz` would never answer ready); the lab-rig acknowledgement for both is
`{yuzu_gw, [{allow_no_listeners, true}]}` (only the literal `true`), which unit tests use and
a deployment does not. A `services` entry whose module exports none of that service's methods
is refused too (`{bad_routes, {service_without_routes, Name}}`, a mistyped module); one that
exports only some is accepted and answers the rest `UNIMPLEMENTED`. Moving from the old `{grpcbox, [{servers, ...}]}` shape: see the key mapping
below and [Upgrading the Gateway](upgrading.md#gateway-listeners-move-to-grpc_listeners-the-cowboy-edge--breaking).
This is the production shape, from `gateway/config/sys.config.prod` (comments shortened):

```erlang
{yuzu_gw, [
    {grpc_listeners, [
        %% Agent listener: one-way (server-authenticated) TLS. NEVER give this
        %% listener an auth_fun (see "Moving the agent edge to mutual TLS").
        #{name => agent,
          service_protos => [agent_pb],
          services => #{'yuzu.agent.v1.AgentService' => yuzu_gw_agent_service},
          listen => #{port => 50051, ip => {0,0,0,0}},
          tls => #{certfile   => "/etc/yuzu/certs/default-gateway.pem",
                   keyfile    => "/etc/yuzu/certs/default-gateway.key",
                   cacertfile => "/etc/yuzu/certs/default-ca.pem",
                   verify => verify_peer,
                   fail_if_no_peer_cert => false,
                   witness_client_cert => true},
          acceptors => 32,
          http2 => #{idle_timeout => 180000, max_concurrent_streams => 32}},

        %% Mgmt listener: strict mTLS (the defaults) + peer authorization (the
        %% server identity, an SPKI pin, or either: mgmt_peer_auth_mode).
        #{name => mgmt,
          service_protos => [management_pb],
          services => #{'yuzu.server.v1.ManagementService' => yuzu_gw_mgmt_service},
          listen => #{port => 50063, ip => {0,0,0,0}},
          tls => #{certfile   => "/etc/yuzu/certs/default-gateway.pem",
                   keyfile    => "/etc/yuzu/certs/default-gateway.key",
                   cacertfile => "/etc/yuzu/certs/default-ca.pem"},
          auth_fun => fun yuzu_gw_authz:check_mgmt_peer/1,
          acceptors => 4,
          http2 => #{idle_timeout => 600000, max_concurrent_streams => 4096}}
    ]}
]}
```

| Key | Meaning |
|---|---|
| `name` | Any term; names the listener. Mandatory and unique (the old `{grpcbox, [{servers, ...}]}` shape had no names). |
| `service_protos` | The proto modules (`agent_pb`, `management_pb`) that describe the services the listener serves. |
| `services` | `#{ServiceName => Module}`: the module that serves each service. |
| `listen` | `#{port, ip, socket_opts}`. `ip` defaults to `0.0.0.0`. `port => 0` binds any free port (tests). An optional `socket_opts` list is appended to the socket options; it may not carry `ip`, `ifaddr`, `fd`, `port` or `{local, _}`, which would move the bind away from `listen` (boot refuses them on every listener, because an `ifaddr` of `0.0.0.0` on a listener whose `ip` says loopback would publish the plaintext management plane to the network). It may not carry `client_renegotiation` or `secure_renegotiate` either: the gateway fixes both (see `tls`), and boot refuses them (`listen_socket_opts_set_tls_policy`). |
| `tls` | Keys: `certfile`, `keyfile`, `cacertfile`, `verify`, `fail_if_no_peer_cert`, `ciphers`, `witness_client_cert`, `ktls` (default `false`; `true` terminates the agent listener's TLS in kernel TLS, see [Kernel TLS on the agent listener](#kernel-tls-on-the-agent-listener-ktls)). `witness_client_cert => true` (needs `verify => verify_peer` and `fail_if_no_peer_cert => false` SET EXPLICITLY or at those effective values: `verify_peer` alone defaults `fail_if_no_peer_cert` to `true`, a certificate required, so boot refuses a map that sets only `witness_client_cert`) asks every client for a certificate **without** aborting the handshake on one the gateway cannot validate (expired, issued by another CA) and without requiring one: the certificate is only **witnessed** (`yuzu_grpc:peer_cert/1`) and forwarded to the server as `RegisterRequest.gateway_attested_peer_cert_pem`, which verifies it itself. The TLS handshake still proves the client holds the certificate's key. `sys.config.prod` and `deploy/docker/reference-gateway-sys.config` set it on the agent listener. Omit the map for plaintext HTTP/2 (an explicit choice: a listener with no `tls` map is plaintext whatever certificates are mounted next to it). When present, `certfile`, `keyfile` **and** `cacertfile` are all required and an incomplete map refuses boot. A listener that still carries certificate settings under a legacy key (`transport_opts`, `ssl`) refuses boot rather than running plaintext, so "certificates configured but plaintext" cannot come from a half-converted entry. `verify` defaults to `verify_peer` and `fail_if_no_peer_cert` to `true` (mutual TLS); `verify => verify_none` is one-way TLS and then `fail_if_no_peer_cert` defaults to `false`. TLS 1.2 only. Cipher suites follow the certificate's key type when `ciphers` is unset: ECDHE-ECDSA AEAD suites for an EC key (the generated default certificates), ECDHE-RSA AES-GCM suites for an RSA key (a bring-your-own certificate); an explicit `ciphers` list always wins. FIPS mode is not claimed. The listener also sets `reuse_sessions => false` (every reconnect is a full TLS handshake, so a reconnect herd costs more CPU than with session resumption), `honor_cipher_order => true` (the gateway's list decides the suite, not the client's), and `client_renegotiation => false` with `secure_renegotiate => true` on every TLS listener, agent and management (the gateway answers a client's renegotiation request with a `no_renegotiation` warning alert and does not renegotiate, so a peer cannot make the gateway run one full handshake after another on one connection; an OTP client then carries on unchanged, but an OpenSSL-family client, measured with LibreSSL `s_client`, treats the refusal as fatal (`handshake_failure`) and the connection closes; OTP's own server default allows renegotiation; this is not configurable). Yuzu agents and the server do not ask to renegotiate (not measured against them; gRPC's TLS stack does not initiate renegotiation). A TLS-terminating or re-encrypting load balancer or proxy in front of a gateway listener must not renegotiate toward it either (for example a backend TLS profile with periodic renegotiation): its connections close, and the gateway log has a NOTICE `TLS server: In state connection received CLIENT ALERT: Fatal - Handshake Failure` for each one (observed with LibreSSL `s_client` against the gateway's settings). Pass TLS through, or turn renegotiation off on that profile; listeners built from the old `{grpcbox, [{servers, ...}]}` shape took OTP's defaults for both. **Not supported:** the `tls` map is closed, so an encrypted private key (`password`) and the ssl options `depth`, `crl_check`, `partial_chain` and `versions` that a `transport_opts` map could carry refuse boot. Decrypt the key first (`openssl pkey -in encrypted.key -out gateway.key`, with the file readable by the gateway user only) and use the defaults; supporting them is a follow-up, not something to work around. **Decrypting removes the passphrase protection the key had at rest**: if you answer "are private keys encrypted at rest?" for this key, the answer is now "protected by file permissions and the secret store that mounts it". |
| `auth_fun` | Management listener only: `fun(Der) -> {true, Id} \| true \| false`, run by the stream handler on the peer certificate before a handler exists. Needs `tls`. **Boot refuses an `auth_fun` on any listener that serves the agent service** (`auth_fun_on_agent_listener`), that is, whose `service_protos` include `agent_pb` **or** whose `services` map has `'yuzu.agent.v1.AgentService'` as a key (the management proto embeds the AgentService definition, so `service_protos` alone would miss it), including a combined agent-and-management listener that has one; a combined listener without an `auth_fun` is valid (the integration test uses one). That refusal and the boot and `/readyz` rule are two different tests: the refusal asks whether the entry *serves* the agent service by either route, while boot and `/readyz` require at least one entry that *routes* it (the `services` key). |
| `origin` | Keys: `mode`, `sources`, `trusted_hops`. How the caller's address is decided; default `#{mode => transport}`. See [Client addresses behind a proxy](#client-addresses-behind-a-proxy). |
| `acceptors` | Acceptor processes, a positive integer (default 4). `sys.config.prod` and the reference configs give the agent listener 32 for reconnect storms; the plaintext default, demo and UAT configs set nothing and so run 4. |
| `http2` | Overrides of the Cowboy HTTP/2 options, by Cowboy's own option names; the options the layer owns and any unknown name are refused. Defaults: `idle_timeout` 600000 ms, `max_concurrent_streams` 1024, `max_frame_size_received` 16384, `linger_timeout` 1000, and, on a listener whose `services` map has `'yuzu.server.v1.ManagementService'` as a key (a combined agent-and-management listener included), `max_received_frame_rate` `{100000, 10000}`: 100000 received frames per 10 s. A listener that routes only the AgentService leaves `max_received_frame_rate` unset and so keeps Cowboy's own `{10000, 10000}`, the flood guard for the agents' unauthenticated connections. The management value is ten times Cowboy's because the server sends every command of a fan-out over its one connection to the management listener, at about 2 received frames per call: Cowboy's ceiling is about 5000 calls per 10 s, and past it Cowboy closes the whole connection with GOAWAY `enhance_your_calm` and every call in flight on it fails (`stream_error`). `{100000, 10000}` is about 5000 calls per second, far above the ~205 responses per second measured per server channel even with 8 channels to one gateway, and it is still finite. Raising `max_concurrent_streams` does not help: the ceiling counts frames, not streams. A listener that routes the `ManagementService` also defaults `max_concurrent_streams` to 4096 instead of 1024. The server sends each forwarded command as its own call over its one connection and queues the calls past the cap, so a fan-out takes about the agents' answer time or (agents x mean answer time / cap), whichever is longer. Measured over one loopback connection with 5,000 agents answering uniformly in 0 to 10 s: 30.7 s at 1024, 18.8 s at 2048, 11.9 s at 4096 and 10.1 s at 8192 (25,000 agents: 37.1 s at 4096, 21.7 s at 8192). 4096 brings 5,000 agents to within about 2 s of the answer time. It is not higher because the cap also bounds the memory the management connection can hold: each call in flight can have one response waiting to be written when agents answer faster than the server reads, and 5,000 answers of 256 KiB inside 1 s peaked at about 1 GB in the connection at 4096 and 1.2 GB at 8192. Past 5,000 agents per gateway, more server connections or one message per fan-out (#5956) is the way forward, not a larger cap. The measurement used a gun client that keeps at most the cap in flight, as the server's gRPC C++ client does; it was not repeated with the server itself. `sys.config.prod` and `deploy/docker/reference-gateway-sys.config` set `max_received_frame_rate => {100000, 10000}` and `max_concurrent_streams => 4096` on the management listener explicitly; every other shipped config gets them from the default. `sys.config.prod` and the reference configs set the agent listener's `idle_timeout` to 180000 because agents ping every 60 s (the 60 s default would race the ping) and `max_concurrent_streams` to 32. The shipped plaintext default, demo and UAT configs set neither and so inherit 600000 ms and 1024 streams. The management client pings every 30 s, idle or not, so its connection never reaches the idle timeout. Header-list bound: cowlib 2.22.0 enforces `max_header_list_size` on every request header block (CVE-2026-113431) at 32768 octets (RFC 9113 sizing: name + value + 32 per header). A larger list is refused with a stream error `enhance_your_calm`; see "Connection ceilings and the unauthenticated ports" for what a burst of refusals does to the connection. The gateway sets nothing, so every listener has the bound; `http2` deliberately does NOT accept `max_header_list_size` (a tunable could only weaken it), and `max_headers` (Cowboy's count limit, 100) and `max_fragmented_header_block_size` are accepted keys that no shipped config sets, and they must stay unset, because the bound is the three together. Pins in `yuzu_grpc_listener_tests` and `yuzu_grpc_wire_tests` fail if the listener defaults for any of that change; they do not stop an operator setting either key. |
| `limits` | Keys: `max_connections` (a positive integer or `infinity`, the default; the most simultaneous connections the listener holds, over which Ranch stops accepting until one closes), `max_message_bytes` (a positive integer, default 4194304), `send_timeout_ms` (a positive integer or `infinity`, default 30000), `max_connection_memory_bytes` (a positive integer at least 1048576, or `infinity`; default eight times `max_message_bytes`, i.e. 32 MiB for the 4 MiB default, except on a listener that routes the `ManagementService` and does not serve the agent service, where the default is no ceiling) and `request_timeout_ms` (a positive integer or `infinity`, default 30000). A request message larger than `max_message_bytes` is refused before it is buffered, but a message that fits is decoded in full, so a smaller `max_message_bytes` also bounds the memory one stream can make the gateway decode. `max_connection_memory_bytes` caps a single connection's memory (a `max_heap_size` on the Cowboy connection process that counts the refc buffers its streams hold); a connection that buffers more than this of half-finished requests is killed by the VM and the kill is counted in `yuzu_gw_grpc_connection_killed_total`. The VM checks the ceiling when the connection collects its garbage and counts the binaries that are already dead, so the default is sized from what one well-behaved connection was measured to reach, not from the bytes in flight alone: one message of `max_message_bytes` costs the connection three times its size at its peak (the received chunks, the joined message and the decoded request) plus under 1 MiB, so the 32 MiB default lets two full-size messages complete at once with room to spare and kills a peer holding half-sent full-size streams at about the eighth. Do not set it below about four times `max_message_bytes`: an agent sending one full-size message can then be killed. The ceiling also counts the responses waiting to be written, which is why the management listener has none by default: its one peer is the pinned server sending a whole fan-out over one connection, and when the agents answered together with large responses the ceiling (then 16 MiB, equal to Cowboy's own 16 MB output-buffer alarm) killed that connection, and every call on it, before Cowboy's backpressure could act. Without it, Cowboy's buffer alarm paces the senders and the connection holds about 16 MB plus one response per stream in flight; set `max_connection_memory_bytes` on the management listener to keep a hard cap anyway. A combined agent-and-management listener serves anonymous agents and keeps the ceiling. `request_timeout_ms` is how long a unary or server-streaming stream may buffer its one request before it is aborted `DEADLINE_EXCEEDED` (counted in `yuzu_gw_grpc_recv_timeout_total`) and its buffer dropped; it never cuts a bidirectional or client-streaming handler (an agent's long-lived `Subscribe`), which runs before any message, and a `grpc-timeout` the client sent runs alongside it with the earlier of the two winning. The gateway ends a call that carries a `grpc-timeout` with `DEADLINE_EXCEEDED` a tenth of that timeout early, at most 1 s early (299 s for the server's 300 s calls), so the client receives the status before its own deadline instead of resetting the stream: when thousands of the server's calls expire together, their resets exceed Cowboy's `max_cancel_stream_rate` (500 per 10 s) and Cowboy closes the whole management connection. Tested with a gun client; that the server's gRPC C++ client then sends no reset is standard gRPC behaviour but was not observed against the server. Together these two bound an unauthenticated peer that opens streams and stalls them half-sent (see "Connection ceilings and the unauthenticated ports" below). `max_connections` bounds the file descriptors a listener's connections can take. It is **not protection against a hostile peer**: see that same section for what it does and does not do on each listener. `sys.config.prod`, the reference configs and the packaged release config (`gateway/config/sys.config`, the one the release packages and the systemd unit run) set `max_connections => 60000` on the agent listener (the systemd unit's `LimitNOFILE` of 65536 less about 5500 of headroom for the upstream channel, the health and metrics ports, the management listener, Erlang distribution and files, so it holds to a fleet of about 30000 agents; raise it together with `LimitNOFILE` and keep about 5500 below it, lower it if the limit is lower) and `max_connections => 256` on the management listener. Both set `max_message_bytes => 4194304` explicitly, which is the default and gRPC's default receive limit: it is not lowered on the agent listener because an agent's installed-software inventory blob may be 3 MiB by design. The agent listener also sets `max_connection_memory_bytes => 33554432` and `request_timeout_ms => 30000` explicitly (both the defaults). The demo and UAT configs set no `limits`, so `max_connections` is `infinity` there, but the memory ceiling and request deadline still apply at their defaults. Size the file-descriptor limit for the listener's `max_connections` plus the other sockets (about 1.5 to 2 times the agent count plus 200 in use). |

**Connection ceilings and the unauthenticated ports (known residual risk).**
`limits.max_connections` bounds file descriptors. It does not protect either port from a
peer that wants to hold connections, and this is what it does on each listener:

- *Before it existed* both listeners had no ceiling (`infinity`), so a flood of connections
  exhausted the gateway process's file-descriptor limit and took down everything in the
  process: the upstream channel, the health and metrics ports and Erlang distribution as
  well as the listeners. A ceiling keeps the process alive. It does not keep the port
  serving.
- *Agent listener (`:50051`), 60000.* The port is unauthenticated by design: an agent that
  has not enrolled has no certificate. A connection that has not finished the PROXY header
  (about 1 s) or the TLS handshake (10 s) is closed on those timers, and one that then sends
  nothing is closed by the listener's `idle_timeout`. A connection that keeps sending is
  **not**: any received data, a `PING` included, resets Cowboy's idle counter
  (`cowboy_http2.erl` `loop/2` in Cowboy 2.21.0, read from the source, not measured), so a peer that
  has completed the handshake can hold the connection open for as long as it likes. A peer that holds
  60000 of them fills the ceiling; new connections then wait in the kernel's listen
  backlog while the agents already connected are unaffected until they reconnect, and
  a gateway restart frees the slots only until the peer reconnects. This predates the
  ceiling, which only changed what the same flood exhausts, and it is an accepted residual
  risk of the unauthenticated agent port with follow-up work, not a fixed defect. Mitigate
  it by limiting connections per source address at the L4 balancer or firewall. Behind a
  proxy the gateway sees only the proxy's address, so the limit has to be on the proxy.
  What the ceiling does **not** bound — the *memory* a held connection can consume — is
  bounded separately: `limits.max_connection_memory_bytes` kills a connection that buffers
  more than its ceiling of half-finished requests, `limits.request_timeout_ms` aborts a
  single stalled request, and node-wide memory shedding (below) suspends the whole listener
  before the node runs out. A held but quiet connection still occupies a slot; those three
  stop a held connection from being turned into a memory-exhaustion attack.
- *Header-list refusals on the agent listener (`:50051`) and the management listener (`:50063`).*
  A request whose decoded header list is over 32768 octets is refused as a **stream error**
  (RST_STREAM `enhance_your_calm`, the handler never runs) and the connection keeps serving. A
  burst is different: Cowboy's `max_reset_stream_rate` (default 10 resets per 10 s) closes the
  whole connection with GOAWAY `enhance_your_calm` at about the tenth refusal in 10 s, and every
  stream in flight on that connection dies with it. Behind an L7 HTTP/2 load balancer that shares
  one upstream connection across agents, one agent's refusals therefore kill the other agents'
  streams on it: such a proxy must not share one upstream connection across agents. The closure
  shows as `yuzu_gw_grpc_connections_closed_total{reason="enhance_your_calm"}`; a single
  refusal has no counter. Measured bounds (one-off runs, not part of the test suite): a flood of 200 connections x 8 streams x 90 headers x 4000 B peaked at 163 MB over a
  107 MB baseline with 0 handler calls, (a comparison run without the bound reached 713 MB and
  1600 handler runs); `max_headers` (100) closes the connection at 98 to 101 headers (the count is
  every decoded field, pseudo-headers included); a header block over 16384 octets gets
  `FRAME_SIZE_ERROR`. The limit is deliberately not tunable: `max_header_list_size` is refused by
  the `http2` allow-list, which fails safe (`max_headers` and `max_fragmented_header_block_size`
  stay accepted keys; see the `http2` row).
- *Management listener (`:50063`), 256.* The only peers that need it are the server's
  replicas, one connection each. Who can hold the other slots depends on how far the
  connection gets. **Before the TLS handshake**, anyone with layer-4 reach to the port can
  hold a slot, for up to the 10 s handshake timeout. **After the handshake**, any holder of
  a certificate issued by the install CA can hold it for as long as `PING`s keep the
  connection busy; every enrolled agent has such a certificate, and peer
  authorization (the server identity and/or the SPKI pin in `mgmt_peer_pins`, per
  `mgmt_peer_auth_mode`) is checked later, per stream (against the identity resolved at
  boot and the key the pin watcher last published, with no file I/O on the connection),
  so it does not turn the connection away. About 256 held connections stop the server making **new** connections to the
  gateway; connections already established are unaffected. This is a **known, accepted
  limitation that will not be fixed in the gateway** (owner decision, 2026-10-10): you must
  firewall the management port so that only the server replicas can reach it, and the
  preferred deployment multi-homes the server so that its management- and gateway-facing
  interface is on a different network interface from the agent- and database-facing
  ones. The shipped composes do not publish `:50063`. The practical lever is `listen.ip`:
  set the management listener's `ip` to the address of the management interface (for
  example `listen => #{port => 50063, ip => {10,0,5,12}}`), so the port is not bound on
  the agent-facing interface at all. The shipped configs bind `{0,0,0,0}`, so this is a
  change you make. The gateway cannot check that the firewall rule exists or that the
  interfaces are separate, and a host that the firewall allows can still hold slots.
  *Detection* (there is no gateway metric at the ceiling): on the gateway host,
  `ss -Htn state established '( sport = :50063 )' | wc -l` against the number of server
  replicas (each holds one), `ss -Htn state syn-recv '( sport = :50063 )' | wc -l`, and the
  Recv-Q of `ss -ltn '( sport = :50063 )'` (connections the kernel accepted that the
  listener has not); on the server, `yuzu_server_gateway_forward_total{status="unavailable"}`
  rising, which counts commands to gateway-connected agents that could not be
  forwarded (the connection never became ready, was still not ready and had failed
  under 15 s before so the batch was not made to wait, or failed after the send), whatever the cause, so it says the
  forward path is failing, not why. The shipped alert `YuzuGatewayForwardUnavailable` fires on
  `increase(yuzu_server_gateway_forward_total{status="unavailable"}[10m]) > 0`. *Recovery*: find the source address in the `ss` output and
  block it at the firewall. A process restart does not clear it (the peer reconnects), and
  the server's established connection is unaffected throughout.

**Node-wide memory load shedding.** The per-connection bounds above cap one
connection; a large enough fleet of well-behaved connections, or a flood that each
stay just under their own ceiling, can still drive the node's total memory up. The
memory shedder (`yuzu_gw_memory_shedder`) is the backstop: it samples
`erlang:memory(total)` every `interval_ms` and, above a **high-water mark**, calls
`ranch:suspend_listener/1` on the **agent** listener(s), and below a **low-water mark**
it resumes them. The two marks give hysteresis so a node hovering at the line does not
flap. The **management listener is never suspended**: the operator and command plane
stays reachable so you can drain the fleet and act on the pressure.

*What a new agent connection sees while shedding.* Suspending a listener closes its
listen socket, so a new connection to the agent port is **refused** at once
(`ECONNREFUSED`); connections the kernel had queued but the gateway had not yet
accepted are reset. Every connection already established is untouched and keeps
working. This is deliberate, rather than leaving new connections waiting in the kernel's
listen backlog: a refused agent goes straight into its reconnect backoff (a random wait
between 1 s and three times its previous wait, at most 300 s) and a load balancer retries a refused connect on another node,
while a connection parked in the backlog completes the TCP handshake, makes the agent
wait for a TLS handshake nobody answers until gRPC gives up (about 18 s, measured
against a server that accepts TCP and never answers), is not
retried elsewhere by the balancer, holds kernel socket memory that counts against a
container's memory limit, and is accepted in one burst with all the others when the
shedder resumes. Agents randomise each reconnect delay (see Agent reconnect and
failover), so a refused fleet does not all retry at the same instant; the first retry is spread over only
three seconds and the backoff widens it over the following minutes. While shedding, `/readyz`
reports not-ready (the agent listener reads as not running, `"listeners":false`), so a
load balancer drains this node automatically.

*When a suspend or resume fails.* Resuming opens the listen socket again, which can fail:
`eaddrinuse` if another process took the port while it was closed (or, with a very short
`interval_ms`, if the resume comes before the VM has finished closing the old socket; the
next tick then succeeds), `emfile`/`enfile` if the gateway is out of file descriptors. The shedder then leaves that listener as it is
and tries again on every tick. It logs the first failure (`could not resume agent
listener(s) ... retrying every N ms`), then at most once a minute while it lasts, and
the success; it counts each failed attempt in
`yuzu_gw_memory_shedding_transition_failures_total{action}` and shows the listeners still
not moved in `yuzu_gw_memory_shedding_transition_failing{action}`. `/readyz` stays 503
until the listener is actually running again. The alert
`YuzuGatewayMemorySheddingTransitionFailing` fires only when a failure has lasted 5
minutes, and says what to do. The same applies the other way round to a suspend that
fails (the listener keeps accepting and the shedder keeps trying). If the shedder process
itself restarts while it has a listener suspended, the new process finds the listener
suspended, treats it as shed and resumes it once memory is at or below the low-water mark.

Configure it under `{yuzu_gw, [{memory_shedding, #{...}}]}`:

| Key | Meaning | Default |
|---|---|---|
| `high_water_fraction` / `high_water_bytes` | The mark above which the agent listener(s) are suspended, as a fraction of the memory limit (below) or absolute bytes (bytes win if both are set). Must be below the memory limit. | `0.75` of the memory limit, or `low_water_bytes` x 0.75 / 0.65 when only `low_water_bytes` is set |
| `low_water_fraction` / `low_water_bytes` | The mark below which they resume. Must be below the high-water mark. | `0.65` of the memory limit, or `high_water_bytes` x 0.65 / 0.75 when only `high_water_bytes` is set |
| `interval_ms` | How often `erlang:memory(total)` is sampled, and how often a failed suspend or resume is retried. | `1000` |
| `enabled` | `false` turns the shedder off. | `true` |

*The memory limit* a fraction applies to is the smaller of the host's memory and the
cgroup memory limit the gateway runs under, read once at start without adding `os_mon`:

- host memory: `MemTotal` in `/proc/meminfo` on Linux, the `hw.memsize` sysctl on macOS;
- cgroup v2: `memory.max` (`max` means no limit); cgroup v1:
  `memory/memory.limit_in_bytes` (a value of 2^62 or more means no limit). Both are read
  in the gateway's own cgroup (from `/proc/self/cgroup`) and in each parent up to the root
  of `/sys/fs/cgroup`, and the smallest limit wins, so a container's memory limit
  (`docker run --memory`, a Kubernetes `resources.limits.memory`) and a systemd
  `MemoryMax=` on the unit or its slice are all seen.

Before this, the fraction was of the host's memory only, so a gateway in a container with
a memory limit below the host's memory never shed before the kernel's OOM killer stopped
it. The gauges `yuzu_gw_memory_shedding_high_water_bytes` and
`yuzu_gw_memory_shedding_low_water_bytes` show the marks the shedder resolved, and its
start-up log line names the limit and where it came from (`cgroup_v2`, `cgroup_v1` or
`host`): check them against the container's limit after a deployment. A cgroup file that
exists but cannot be read or parsed is logged as a warning and skipped; the shedder then
uses the host's memory, which may be too high, so set `high_water_bytes` and
`low_water_bytes` below the limit in that case. `memory.high` (a
throttling threshold, not a kill) is not read. A limit changed while the gateway runs
(`docker update --memory`) takes effect at the next restart.

*What is sampled* stays `erlang:memory(total)`, the memory the VM has allocated, not the
cgroup's `memory.current`. It is what the agent connections cost and what shedding them
relieves, it needs no file read per sample, and it does not move with the page cache
(`memory.current` counts file cache that the kernel reclaims before it kills anything, so
log writes alone could trip the shedder). The cost is that it leaves out what the cgroup
also counts: allocator overhead (memory the VM holds from the OS but has not handed out),
memory outside the VM's allocators and kernel socket buffers. The default high-water mark
of 0.75 of the limit leaves that quarter for them. Compare
`yuzu_gw_beam_memory_bytes{type="total"}` with the container's working set (cAdvisor's
`container_memory_working_set_bytes`) under load; if the gap is more than about a quarter
of the limit, lower the fractions.

*One absolute mark.* Setting only `high_water_bytes` is enough: the low mark is
derived from it with the ratio of the defaults (`high_water_bytes` x 0.65 / 0.75, so
1 GiB gives a low mark of about 0.87 GiB). Setting only `low_water_bytes` derives the
high mark the other way (x 0.75 / 0.65); if that would reach the memory limit, the high
mark is put halfway between the low mark and the limit. A mark set as a fraction is not
replaced: `high_water_bytes` with an explicit `low_water_fraction` uses that fraction.
Before, the unset mark took its fraction default, so `high_water_bytes => 1 GiB` on a
16 GiB host put the low mark at 10.4 GiB, above the high mark, and shedding was off with
nothing but a warning line.

*Marks that cannot work refuse to start.* With shedding enabled, the gateway resolves
the marks at boot against the memory limit it reads and refuses to start (`Refusing to
start: {yuzu_gw, memory_shedding}: ...`, naming the settings and their values) when the
low mark is not below the high mark, when a mark is at or above the memory limit (it
could never act before the OOM killer), or when a mark is not positive. A malformed
`memory_shedding` map (an unknown key, a value of the wrong type) refuses to start too.

Where no limit can be read at all (no cgroup, no `/proc/meminfo`, not macOS) and a mark
is a fraction, the shedder runs **inactive** rather than failing boot: it is a backstop,
and the per-connection and per-stream bounds still hold. It logs `gateway memory
shedding is inactive: memory_limit_unknown`, the gauge
`yuzu_gw_memory_shedding_inactive` reads 1, and the warning
`YuzuGatewayMemorySheddingInactive` fires after 10 minutes: set `high_water_bytes`
below the memory the gateway may use (read at start, so it applies at the next gateway
restart). The gauge reads 0 while the shedder runs, when `enabled` is `false`, and when
there is no agent listener to shed.

Metrics: `yuzu_gw_memory_shedding_active` is a gauge, `1` while the gateway is shedding
(memory passed the high-water mark and has not yet fallen to the low-water mark) and `0`
otherwise; `yuzu_gw_memory_shedding_suspensions_total` counts each time shedding began.
The failure metrics, the mark gauges and `yuzu_gw_memory_shedding_inactive` are
described above. The shipped alert `YuzuGatewayMemorySheddingActive` fires while the
gauge is `1` for 3 minutes, and `YuzuGatewayMemorySheddingInactive` while shedding is
enabled but not running for 10 minutes (`docs/prometheus/yuzu-alerts.yml`). **Tuning:** if the node sheds under normal load, the
node is undersized for the fleet (lower the fleet per node or raise the memory); if it
never sheds under a flood that is hurting it, lower the high-water mark. Leave at least a
few points between the two marks so it does not flap. The kill and receive-timeout
counters above (`yuzu_gw_grpc_connection_killed_total`,
`yuzu_gw_grpc_recv_timeout_total`) tell you whether the pressure is a flood of
half-finished requests rather than genuine fleet growth.

**Giving memory back after a drop.** After a reconnect storm or a drain, the
gateway's memory does not fall back with its agent count by itself: most of what it
still holds is garbage in the long-lived processes whose heaps grew during the storm
(the connection supervisors, the acceptors, the registries), which are rarely
collected once they are quiet again. `yuzu_gw_mem_reclaim` reads the agent count
every `interval_ms` and, when it has fallen by a quarter of its peak and by at least
1,000 agents, garbage-collects every process holding more than `gc_min_bytes`, so the
VM can hand that memory back to the OS. It runs a second pass (the follow-up) once
the count has settled, because the count falls before the closing connections'
processes and buffers have gone, and because after a reconnect storm the first pass
runs in the trough, before the reconnecting agents' handshakes have made their
garbage. The follow-up runs at the first count reading, at least `followup_ms` after
the first pass ended, at which the last `settle_ticks` + 1 readings differ by at most
`settle_fraction` of the highest, and at the latest `followup_max_ms` after the first
pass (never sooner than `followup_ms`). A drain that stays down settles at once, so
its follow-up comes at the first reading at least `followup_ms` after the first pass
(with the defaults, 30 to 40 seconds after it; before this release it was exactly
`followup_ms`); a storm's comes after the agents are back. A residual fleet of under
about 50 agents that keeps moving by an agent a reading does not count as settled,
and gets its follow-up at `followup_max_ms`. A new drop while a follow-up is pending
runs its own pass and replaces that follow-up, so drops repeated more often than
`followup_max_ms` get one pass each but no follow-up. Settling reads the count only:
churn that keeps the count steady while agents reconnect counts as settled.

A reconnect storm can be shorter than `interval_ms`: every agent drops and is back
before the next reading, so the count never shows the fall (at 5,000 agents on
2026-12-04 it was back in 5.5 s and no pass ran). Each reading therefore also counts
the agents that registered since the previous one. When that turnover is at least
`min_drop` and at least `drop_fraction` of the peak, `min_gap_ms` has passed since
the last pass, and no follow-up is already pending, the follow-up is armed as above,
without a first pass (the storm's garbage is still being made), timed from that
reading; it logs `gateway memory reclaim: N agents registered since the last
reading (M connected); follow-up pass armed`. When the gateway starts, a ramp that
brings at least `min_drop` agents in one reading, and at least `drop_fraction` (a quarter) of the agents connected
after that reading, arms one such pass too; if agents are still arriving when it arms,
it runs once they stop, at the latest at `followup_max_ms`. `followup_ms` `0` turns this trigger off along
with the follow-up. The count is one scan of the agent table per reading, so a very
small `interval_ms` costs CPU on a large fleet.

On glibc Linux each pass then also calls `malloc_trim(0)`, which returns the free
pages of the C allocator (OpenSSL's, for one); it is also called on its own every
`trim_interval_ms`. The release's VM flags also bear on how much memory comes
back; see "Idle memory and CPU: the VM settings".

*What a pass cannot return.* Measured on 2026-12-04 at 5,000 agents over TLS, the
settled pass left memory 7.4% to 11.5% above its pre-storm level two minutes after the
agents were back (9.5% to 16.2% without it; the range pools the shipped design with
two variants, a second settled pass and collecting every process, that measured the
same). Most of the remainder is VM allocator carriers the storm grew (binary, ETS and
fixed-size allocations, which garbage collection does not move), so neither variant
changed it measurably. Those figures were measured with the `aobf` allocator strategy
this release no longer sets; see the update below. Size gateway memory for the
post-storm level, not for the pre-storm level. The
effect at 20,000 agents and above has not been measured: check
`yuzu_gw_beam_memory_bytes` and the container working set after a reconnect drill.

*Update 2026-12-07: the binary and ETS allocators are on the VM's default strategy.*
The figures above were measured with `+MBas aobf` and `+MEas aobf` in `vm.args`. Those
two flags also switch off the VM's carrier abandoning (and with it `+Muacful` for those
two allocators), which is the likely reason the binary and ETS carriers the storm grew
were kept: the comparison below changed the strategy and carrier abandoning together, so
their effects were not measured apart. They are removed from this release's `vm.args`
(`+MBlmbcs 512` stays). The comparison used the scale suite's `idle_memory` case
(`docs/testing/gateway-scale-tests.md`), extended with a full drop and reconnect by a
development harness that is not in this release, at 5,000 TLS agents, three runs each on
one Linux host with a development build using the kTLS transport (2026-12-06). Memory
two minutes after the agents were back was about 10% above its pre-storm level with the
two flags and level with it (about 0%) without them; ETS carriers kept after the storm
fell from about 117 MiB to about 20 MiB. Idle memory and reconnect time did not change
measurably, and idle CPU stayed within run-to-run spread. At 20,000 agents the
post-storm figure could not be judged, because the pre-storm level was still rising in
every run; ETS carriers kept after the storm were again much lower without the flags
(about 38 MiB against about 524 MiB). Peak memory during the storm was not higher
without the flags at 5,000 agents (about 2.4 GiB against 2.5 GiB all-in) and within
run-to-run spread at 20,000 (about 7.8 GiB with them, 7.9 GiB without). Not measured:
the release's own TLS transport (not kTLS), the Alpine (musl) image, and command fan-out
bursts. These are single-host figures, not sizing figures: keep sizing for the
post-storm level and check it with a reconnect drill.

*Which builds trim.* The `malloc_trim` call is a small NIF compiled only when the
gateway is built on glibc Linux: the chiselled image (`Dockerfile.gateway.chisel`) and
a release built on a glibc Linux host (the `.deb` and `.rpm`) have it; the default
Alpine image (musl has no `malloc_trim`), macOS and Windows do not, and there every
pass is garbage collection only. The first pass on such a build logs one notice,
`gateway memory reclaim: malloc_trim unavailable (...); garbage collection only`.

*What a pass logs and costs.* Each pass logs one notice line, `gateway memory reclaim:
#{trigger => ..., agents => ..., gc_processes => ..., trim => ...,
rss_anon_kb_before => ..., rss_anon_kb_after => ..., ms => ...}`, where `trigger` is
`drop`, `followup` or `manual` (the RSS figures come from `/proc/self/status` and are
`undefined` off Linux). There is no metric for it. Measured on a transport and
HTTP/2 probe, not the full gateway (10,000 TLS connections and a 30,000-handshake
storm, all closed; 2026-10-29): two minutes after the close, the memory held above the
pre-test level fell from 343 MiB (musl) and 251 MiB (glibc) to about 150 MiB on both
with these passes, and to 121 MiB on glibc with `malloc_trim` too (that run also had
two other allocator settings this release does not ship). A pass walks every process
on the node; over 300,000 processes it took 350-450 ms on a laptop (2026-10-29). It
runs in its own process, never on an agent's call path, and `malloc_trim` runs on a
dirty scheduler.

Configure it under `{yuzu_gw, [{mem_reclaim, #{...}}]}` (read once at start; no
`YUZU_GW_*` environment variable maps to it; not present in any shipped `sys.config`).
A value of the wrong type or out of range, or an unknown key, is logged as a warning
(`gateway memory reclaim: ignoring ...`) and the default is used; it never stops the
gateway starting.

| Key | Meaning | Default |
|---|---|---|
| `enabled` | `false` turns it off (no pass, no trim). | `true` |
| `interval_ms` | How often the agent count is read (a positive integer). | `10000` |
| `drop_fraction` | The fall below the peak that triggers a pass, as a fraction of the peak (above 0, at most 1). | `0.25` |
| `min_drop` | The fall must also be at least this many agents. | `1000` |
| `min_gap_ms` | The shortest time from one pass to the next pass the count triggers, or to a turnover arm (the follow-up pass is not held back by it). | `60000` |
| `gc_min_bytes` | Only processes holding more than this many bytes are collected. A hibernated agent connection holds a few KB and is skipped. | `32768` |
| `followup_ms` | The follow-up pass runs no sooner than this after the first; `0` runs no follow-up and turns the turnover trigger off. | `30000` |
| `settle_ticks` | How many readings before the current one must agree with it before the follow-up runs (each `interval_ms` apart); `0` runs the follow-up at `followup_ms` whatever the count does. | `2` |
| `settle_fraction` | The readings agree when the highest and lowest differ by at most this fraction of the highest (0 to 1). | `0.02` |
| `followup_max_ms` | The follow-up runs by this long after the first pass (or the turnover reading) even if the count never settles; never sooner than `followup_ms`. | `90000` |
| `trim` | `false` stops every `malloc_trim` call (after passes and periodic); the passes still collect. | `true` |
| `trim_interval_ms` | `malloc_trim(0)` on its own this often, whatever the count does; `0` never. | `300000` |

The time values (`interval_ms`, `followup_ms`, `followup_max_ms`, `trim_interval_ms`)
must be at most 4294967295 (about 49 days); a larger one is ignored with the warning
above. The count and turnover functions are test seams, not settable from a
`sys.config` file.

A leftover `{grpcbox, [{servers, ...}]}` block **refuses boot**: nothing reads it, so
it would configure no listener while the file reads as if it did. The same goes for a
leftover `{grpcbox, [{client, ...}]}` block (the upstream channel to the C++ server, now
`{yuzu_gw, [{upstream_client, ...}]}`; see [The upstream client](#the-upstream-client)).
The gateway contains no `grpcbox` application, so no `{grpcbox, ...}` block of any kind
belongs in a `sys.config` any more. Both refusals are checked before any listener is
bound.

**Moving an old config.** The key mapping from the grpcbox shape, one listener at a time
(a worked before and after, the refusal text and the roll-out order are in
[Upgrading the Gateway](upgrading.md#gateway-listeners-move-to-grpc_listeners-the-cowboy-edge--breaking)):

| Old key (inside `{grpcbox, [{servers, [...]}]}`) | New key (inside `{yuzu_gw, [{grpc_listeners, [...]}]}`) |
|---|---|
| `grpc_opts => #{service_protos, services, auth_fun}` | Dissolved: `service_protos`, `services` and `auth_fun` are keys of the listener entry itself. |
| `listen_opts => #{port, ip}` | `listen => #{port, ip}` |
| `transport_opts => #{ssl => true, certfile, keyfile, cacertfile, verify, fail_if_no_peer_cert}` | `tls => #{certfile, keyfile, cacertfile, verify, fail_if_no_peer_cert}`. `ssl => true` is gone: the presence of the `tls` map turns TLS on. A legacy `transport_opts` key refuses boot. |
| `pool_opts => #{size => N}` | `acceptors => N` |
| (none) | `name`: mandatory and unique. |
| (none) | `origin`, `http2`, `limits`: new, all optional. |
| `{yuzu_gw, [{agent_listen_addr, ...}, {agent_listen_port, ...}, {mgmt_listen_addr, ...}, {mgmt_listen_port, ...}]}` | Dead. No code reads them, and a config can keep them harmlessly; the bind address and port are `listen`. |

The block `grpc_listeners` belongs in is the `yuzu_gw` application block, not `grpcbox`:
a `grpc_listeners` key placed under `grpcbox` is ignored, and the gateway then refuses
to boot for lack of listeners.

**Environment overrides for the listeners.** `YUZU_GW_AGENT_PORT` rewrites
`listen.port` of the entry whose `service_protos` contains `agent_pb`, and
`YUZU_GW_MGMT_PORT` that of the entry serving `management_pb` (applied at start by
`yuzu_gw_app:apply_listener_port_overrides/0`). An override applies only when
**exactly one** entry serves the proto: with none, or with several (two agent listeners,
one for an F5 path and one for a router path, say), the variable is logged as a warning
that names it and is ignored, because one port cannot be applied to several listeners
without creating a duplicate. A value that is not an integer from 0 to 65535 is logged
and ignored. On a single combined agent-and-management listener only `YUZU_GW_AGENT_PORT`
can apply. The `agent_listen_port` / `mgmt_listen_port` keys that older configs still
carry are dead and are left alone. **Check `YUZU_GW_MGMT_PORT` before you upgrade:** the server's
Settings page lists it with the default 50052, but the management listener is on 50063 and the
variable is now live, so a gateway whose environment carries `YUZU_GW_MGMT_PORT=50052` moves its
management listener to 50052 on first start (and the server's command connections then fail).
Leave the variable unset, or set it to the port in `listen`. The `YUZU_GW_TLS_*` variables still do not drive the
listeners' certificates (#1291): certificate paths are in the `tls` map.

**Readiness.** `/healthz` answers 200 whenever the health endpoint itself responds; it checks
no other process. The endpoint serves each connection in its own process and waits at most
2 s for the request, so a client that connects and sends nothing does not hold up the probes
behind it; at most 64 connections are served at once, and past that new ones wait in the
listen backlog until one finishes. `/readyz` answers 200 only when every check in its body passes, and 503
`not_ready` otherwise: the registry, upstream, agent supervisor and router processes are alive
(`registry`, `upstream`, `agent_sup`, `router`); the registry's session index table exists
(`sessions_index`); no upstream channel's latest connection attempt failed on unusable TLS
files (`upstream_tls_files`); the upstream circuit breaker is not open (`circuit_breaker`: with one
upstream endpoint its breaker; with several, ready while at least one endpoint is usable, that is its
breaker is not open (closed or half open) and a connection of it is up, see [Per-endpoint circuit
breakers](#per-endpoint-circuit-breakers); read
from the state the upstream process publishes rather than by a call into it, so it answers at
once while that process is inside a slow RPC); and
every configured listener is running (its Ranch listener `{yuzu_grpc, Name}` reports `running`,
shown as `listeners`) with at least one of them routing the AgentService (the same rule as boot: the entry's `services` map has the key `'yuzu.agent.v1.AgentService'`); an empty list, or a list with no entry that routes it, is ready only with `allow_no_listeners` set to `true`. The `listeners` check asks
Ranch and does not connect to the ports, and the `upstream` check tests only that the process is
alive, so a 200 does not show that a running listener accepts connections or that the server is
reachable. A listener whose Ranch status is not `running` turns `/readyz` red (503)
instead of leaving a "ready" gateway that accepts nothing.

**`cluster_id`** (the `cluster_id` key above, or the `YUZU_GW_CLUSTER_ID` environment
variable, which replaces it when set): the name is stamped on every notification as
UTF-8, and the two sources are read by different rules (INFERRED from the code and unit
tests; the `sys.config` forms were also checked with `file:consult` and `erl -config`
under a C locale and a UTF-8 locale, with identical results; none of it was run on a rig):

- **Environment variable.** The VM hands the text over in its native name encoding:
  latin1 in the shipped images (no `LANG`, `LC_ALL` or `+fnu`), UTF-8 under a UTF-8
  locale. The gateway recovers the original bytes and requires them to be valid UTF-8,
  so a name typed in a shell gives the same bytes on both. Bytes that are not UTF-8, a
  surrogate or a code point above 16#10FFFF are refused. Limit: on a UTF-8 native node
  a byte sequence that is not valid UTF-8 is read as latin1 characters, which cannot be
  told from valid text, so only a latin1 node (the shipped images) can refuse it.
- **`sys.config`.** Independent of the node's locale. A binary must already be valid
  UTF-8; a string is read as Unicode code points. The working forms for a name with a
  non-ASCII character are the string `"Z\x{FC}rich"` (or the name typed as UTF-8 text
  inside the quotes) and the binary `<<"Z\x{FC}rich"/utf8>>`. A plain binary
  `<<"Z\x{FC}rich">>` is the single byte 16#FC, which is not valid UTF-8, and is
  refused at boot. A plain `<<"...">>` binary that holds code points above 255 is
  truncated to bytes when the file is read, and is accepted only if the surviving
  bytes happen to be valid UTF-8 (`<<"\x{140}\x{141}">>` reads as the two bytes of
  `@A`, a different name from the one written), so always use the `/utf8` form.
  (INFERRED, and checked with `file:consult` on OTP 28.4.2 for these forms.)
- **Refusal.** A name that cannot be represented makes the gateway refuse to start:
  `yuzu_gw_app:start/2` returns `{error, {invalid_cluster_id, env}}` (the variable) or
  `{error, {invalid_cluster_id, app_env}}` (the `cluster_id` setting) and logs a
  critical line that names the source and never prints the value (the runbook row has
  the line). Most refusals come from `sys.config`; the variable is refused only for
  bytes that are not UTF-8 on a latin1 node. When the variable is set it replaces the
  setting, so only it is checked. The environment override also logs
  `ENV override: YUZU_GW_CLUSTER_ID cannot be represented as UTF-8; ignoring it (the
  value is not logged)`: it never echoes the value.

It refuses rather than warns and falls back because the cluster id pins agents to a
trust zone, so starting under a different id is wrong, and starting with an id that
makes every notification fail to encode would silently lose all stream status. An
empty name is still accepted, and the default is `default`. What a cluster id means
for routing is in [ADR-2002](../adr/2002-high-availability-architecture.md) section 7.

**Upstream client tuning** (proxied calls, registration replay and pending notifications; application env keys read by the upstream
client at start, except `upstream_call_timeout_ms` and `upstream_rpc_timeout_ms`, which are read on every call; set them in the `yuzu_gw` section of `sys.config`. No
`YUZU_GW_*` environment variable maps to any of them. Of the six `guardian_*` keys below, the five hold keys are read once, when the supervisor creates the hold table as the gateway starts, and `guardian_forward_max_inflight` when the upstream client starts. Changing any of them needs a gateway restart, which discards the hold):

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `registration_replay_start_jitter_ms` | 1000 | 0 to 60000 | A full replay (when a heartbeat verdict shows the server lost its state, see "What starts a full replay") starts after a random delay of 0 to this many ms, so gateways that saw the same server come back do not all start at once. `registration_replay_spacing_ms`, which paced the old one-at-a-time drip, is no longer read (#5695) |
| `upstream_register_concurrency` | 48 | 1 to 1024 | Permits for `ProxyRegister` calls in flight at once (live registrations and replays together). See "Upstream call permits" |
| `upstream_replay_concurrency` | half of the above (24) | 1 to `upstream_register_concurrency` | Most of those permits a registration replay may hold, so live registrations always have the rest |
| `upstream_inventory_concurrency` | 8 | 1 to 1024 | Permits for `ProxyInventory` calls in flight at once |
| `upstream_register_queue_max` | 10000 | 0 to 1000000 | Most `Register` requests that wait for a permit; one more is refused `UNAVAILABLE` at once. A `Register` that would wait too long is usually refused before this is reached (see "Upstream call permits") |
| `upstream_inventory_queue_max` | 1000 | 0 to 1000000 | The same for inventory reports |
| `upstream_rpc_timeout_ms` | 5000 | 100 to 60000 | The longest one proxied call or replay may take; a caller with less time left gets what it has left |
| `registration_replay_session_guard_ms` | 10000 | 0 to 3600000 | A session that was just replayed is not queued again by a heartbeat verdict until this many ms have passed. The stamp is taken when the replay is sent, so a stale verdict can arrive up to the 5 s flush deadline (the upstream client's default per-call timeout, 5000 ms in `yuzu_grpc_client`) plus the replay RPC time later (INFERRED from the code): do not set it below 5000 plus the expected replay RPC time, because a smaller guard lets such a stale verdict replay a session the server already knows; the default 10000 is safe (see "Replaying a session the server already knows is not free" under [What happens when the server restarts](#what-happens-when-the-server-restarts)) |
| `registration_replay_queue_max` | 10000 | 1 to 1000000 | Most agents the replay queue holds when a heartbeat verdict appends to it; there is one pending entry per agent, and an id past the cap is counted in `yuzu_gw_heartbeat_verdict_dropped_total{reason="queue_full"}` (so is an id in a verdict that the heartbeat buffer did not cast because the upstream client's mailbox held more than 100 messages, see "Heartbeat batching interval" below). The cap bounds only verdict appends: a full replay walks the registry in chunks of 500 and is not capped (it is bounded by the number of agents the node holds) |
| `notify_pending_max` | three per agent-listener connection (sum of `limits.max_connections`), at least 15000 | 1 to 1000000 | Most stream-status notification keys (agent id, session id and stream home id) the upstream client holds while they cannot be sent, counting the sends in flight. The cap counts keys, not agents. When full, a `DISCONNECTED` evicts the oldest held `CONNECTED`; anything else past the cap is refused and counted. The derivation, the drop policy and the memory per key are under "Stream Status Notification" above. `sys.config.prod` and the reference compose config ship 180000 for their 60,000 connections; change it with `max_connections`. Read once at start and logged in the start line of the upstream client |
| `notify_probe_timeout_ms` | 15000 | 100 to 300000 | The gateway's own deadline for the half-open notification probe. A probe worker that has not reported after this many ms is killed, and the probe fails like any failed probe: its notification goes back to the head of the held queue, the breaker opens again with the doubled backoff, and the next half-open cycle sends a new probe. One WARN `Notify probe worker for <agent> did not answer within <ms>ms and was killed; the notification is held again` is logged per timeout. It bounds the notification probe only, not the call-path RPCs (`ProxyRegister`, `ProxyInventory`, replay), and it does not depend on the upstream client's connect and call bounds. Tuning: 15000 sits above the upstream client's default bounds (a 5000 ms connect and a 5000 ms call), so a healthy upstream answers in milliseconds and a silent one is cut off after one deadline. A `did not answer` WARN that repeats while the server is healthy points at RAISING the value, not lowering it. A value below about 5000 kills probes that would have answered. A killed probe is requeued, so delivery stays at least once. Read once at start (a change needs a gateway restart). Not present in any shipped `sys.config`. A value outside the range, or one that is not an integer, falls back to the default with a WARN that names the key |
| `upstream_idle_probe` | true | `true` / `false` | With several upstream endpoints, whether the gateway probes a half-open endpoint itself, with an empty `BatchHeartbeat`, whenever no probe of that endpoint is out. `false` leaves a recovered endpoint half open until a call that reports its result reaches it (a quiet fleet may never send one). Ignored with one endpoint. Read when the probe is due. Not present in any shipped `sys.config` |
| `guardian_hold_max` | 250000 | 1000 to 1000000 | Guardian events the hold keeps for the whole node. Read once at start (a change needs a restart). See "Guardian forward hold" |
| `guardian_hold_max_bytes` | 256 MiB, clamped to 0.15 of the memory limit when unset, never below 8 MiB | 8 MiB to 1 GiB | Encoded bytes of Guardian frames the hold keeps; also sets each agent's byte share (1/16, at least 1 MiB). A value below 8 MiB is raised to 8 MiB, with a warning that names the key, the value and the minimum (on any memory limit: it is not replaced by the default). Read once at start. See "Guardian forward hold", "Memory" |
| `guardian_hold_max_per_agent` | 512 | 384 to 10000 | Guardian events the hold keeps for one agent. 384 is one replay tail: a lower value cannot admit a whole replay and is raised to 384 at start (a warning names the key, the value and the tail). Read once at start |
| `guardian_hold_ttl_ms` | 600000 | 10000 to 600000 | How long a held Guardian event waits before it is returned as `ttl` (`yuzu_gw_guardian_forward_returned_total{reason="ttl"}`; for an agent that keeps no copy it is `yuzu_gw_guardian_forward_lost_total{reason="no_custody"}` instead). Read once at start |
| `guardian_hold_peer_divisor` | 4 | 1 to 16 | The share of the hold one source address may take, 1/this. `1` turns the bound off. Read once at start. See "Per-address share" |
| `guardian_forward_max_inflight` | 50 | 1 to 50 | Guardian forwards in flight at most (it can only lower the limit). Read once at start |
| `notify_unacked_retry_base_ms` | 1000 | 10 to 60000 | The first backoff before a notification the server refused (`acknowledged=false`) is sent again; each later delay is a random value between this and three times the previous delay, capped at `notify_unacked_retry_max_ms` (the normal phase; a `CONNECTED` in the slow phase waits `notify_unacked_slow_max_ms` instead, see below). See "When the server does not record a notification". Read once at start |
| `notify_unacked_retry_max_ms` | 60000 | 100 to 3600000 (raised to the base when below it) | The longest backoff between resends of a refused notification in the normal phase: once the server accepts again, every refused notification still in that phase is sent within about this long. A `CONNECTED` already in the slow phase (refused continuously for `notify_unacked_slow_after_ms`, 15 minutes by default) is sent within `notify_unacked_slow_max_ms` instead (600 s by default). Read once at start |
| `notify_unacked_disconnected_window_ms` | 120000 | 0 to 3600000 | How long after its first refusal a refused `DISCONNECTED` is still sent again (0: never), then counted lost (`reason="unacknowledged"`). The default is past the server's 90 s route lease, after which the row the `DISCONNECTED` would remove is no longer routable. A refused `CONNECTED` has no window. Read once at start |
| `notify_unacked_slow_after_ms` | 900000 | 0 to 86400000 (0: slowed from the first refusal) | How long, from its first refusal, the server may keep refusing a `CONNECTED` before it is resent only every `notify_unacked_slow_max_ms` (the slow phase, a stopgap until the answer carries a refusal reason, #6059). The default is past a typical degraded-route-store outage, so a refusal shorter than that never slows a session (#6077); the cost is up to this long of resends at the normal backoff for a session the server will never accept. Whether a refusal slows the session is decided when the refusal is answered. An acknowledgement, a newer notification or the end of the session starts the time again. A `DISCONNECTED` is never slowed. Read once at start. It replaces `notify_unacked_slow_after` (a refusal count, never released), which is no longer read: a `sys.config` that sets it gets a WARN at start |
| `notify_unacked_slow_max_ms` | 600000 | 100 to 3600000 (raised to `notify_unacked_retry_max_ms` when below it) | The slow-phase interval: each resend of a slowed `CONNECTED` comes 0.8 to 1 times this long after its refusal. Read once at start |
| `upstream_call_timeout_ms` | 30000 | 100 to 300000 | The budget of a proxied `Register` or inventory report whose agent sent no `grpc-timeout`, from the call's arrival: the wait for a permit and the call itself must fit in it. Read on every call. A value outside the range, or one that is not an integer, falls back to the default with a WARN that names the key |
| `shutdown_flush_budget_ms` | 20000 | 0 to 600000 | How long a planned stop may spend ending the agent sessions and sending their `DISCONNECTED` notices before the processes stop. See "Planned stop". The container's or unit's stop timeout must be larger (40 s is shipped) |
| `agent_restart_intensity` | 2000 | 1 to 1000000 | How many agent owner processes may be restarted within `agent_restart_period_s` before the agent supervisor itself stops and is restarted (shared by all owners). See "When an agent's owner process crashes". Read when the agent supervisor starts |
| `agent_restart_period_s` | 10 | 1 to 3600 | The window of `agent_restart_intensity`, in seconds |

An invalid value for any of these keys falls back to the default and logs a
warning that names the key. See
[What happens when the server restarts](#what-happens-when-the-server-restarts).

**Upstream call permits** (#5695). `ProxyRegister` and `ProxyInventory` run in the
process of the agent's own request, under a permit from
`yuzu_gw_upstream_regulator`, not inside one upstream process. The pools:

| Class | Permits | Wait queue | Notes |
|---|---|---|---|
| `register` | 48 (`upstream_register_concurrency`) | 10000 | live `Register`, served before replays |
| `replay` | at most 24 of the register pool | not counted | registration replays; live registrations always keep the other 24 |
| `inventory` | 8 (`upstream_inventory_concurrency`) | 1000 | `ProxyInventory`; large payloads, not on the connect path |

These are the configured sizes. The permits in force can be lower when the server
allows fewer streams: see "How the gateway sizes its upstream calls" below.

Why these numbers. The register pool, by Little's law: a restarted gateway can
see its whole fleet register at once; 5,000 agents inside the agent's 30 s `Register`
deadline (25 s with margin) is 200 per second, and at 50 to 200 ms per server call
that is 10 to 40 calls in flight, so 48 serves the storm with margin even at 200 ms
(240 per second, 5,000 in about 21 s; of 5,000 that arrive in one burst at that speed,
about 3,500 wait and the rest are refused at once and told when to return, see below). Measured with a mocked server at 50 ms per
call: a burst of 600 `Register` calls was served with 0 refused and 48 in flight at
most, in 0.67 s; the previous serial path refused 503 of the 600 within a 5 s budget.

A request that finds every permit of its pool taken waits in the queue, each with
its own deadline (the agent's `grpc-timeout` less the stream handler's margin, or
`upstream_call_timeout_ms` when it sent none). It is refused `UNAVAILABLE` when the
queue is full (`yuzu_gw_upstream_permit_refused_total{reason="queue_full"}`), when it
is a `Register` that would have to wait longer than half of the time it has left
(`reason="wait_too_long"`; the gateway works the wait out from the number waiting and
from how long recent registrations took, so a slower server makes the usable queue
shorter), or when its deadline passes first (`reason="deadline"`, and the request is not sent:
`yuzu_gw_upstream_calls_dropped_total`); the agent retries.

A `Register` refused for the length of the queue is told when to come back, in the
trailer field `x-yuzu-retry-after-ms` (decimal milliseconds). The gateway gives the
refused agents turns one after the other, at the rate at which it is getting
registrations through, and each agent is told to return 5 s before its turn: at the
least 1 s and at the most 60 s away. A stall of a few seconds hardly changes these
times, and when a slow server recovers the next refused agents are told a short time
again at once. A `Register` refused for another reason that will pass (the server cannot
be reached, the deadline passed in the queue) is told a random time between
`register_retry_hint_ms` and three times that, and so is one refused because the queue
is full before the gateway has completed its first registration since it started: until
then it has no rate to work a turn or a wait out from. One refused because the gateway
is stopping is told nothing: another gateway can take the agent at once. Setting
`register_retry_hint_ms` to 0 stops the field on every refusal; do not do that before a
large enrolment. An agent of this release waits at least as long as it is told, plus a
random part of up to a tenth of the wait, or of up to 3 s if that is longer, and never
longer than 300 s.

**Enroll a large fleet with agents of this release.** An agent that does not know the
field first returns after 1 to 3 s, and the quick refusals then cost more than they
save. Measured with 40,000 synthetic agents (a load generator that follows the field as
the agent does, not the agent program) enrolling through two gateways and one server on
one 16-core machine, eight enrollment tokens, all live after: 110 to 116 s with agents
that read the field, 242 to 312 s with agents that do not, 166 and 186 s with the
previous gateway. With the server stopped twice for 4 s during the enrolment: 110 and
111 s, and 231 s with the previous gateway. With one enrollment token: 336 to 387 s (99%
of the agents after 206 to 221 s), and 452 s (321 s) with the previous gateway. 100,000
agents were not measured; at the same rates they would take about 5 minutes with eight
tokens and about 14 to 16 minutes with one. The server takes registrations that share
one enrollment token one at a time, so use several tokens for a large enrolment, each
with enough uses (`max_uses`) for its share of the agents: for 40,000 agents and 8
tokens at least 5,000 each, and some to spare.

**Before a large enrolment.** Start every gateway first: an agent that is refused keeps
its connection and returns to the same gateway, so one added later takes new agents
only. Use at least 8 enrollment tokens for 40,000 agents: `POST
/api/settings/enrollment-tokens/batch` with `count` 8, `max_uses` 5500 and a `ttl_hours`
longer than the rollout, and give each eighth of the agents its own token. Keep the
calls within the time the gateway gives them: the number of gateways, times
`upstream_register_concurrency` (48), times the time the server needs for one
registration, should stay under about 3 s. With one enrollment token, where the calls of
all gateways wait for each other, the test machine took 8 to 10 ms for each agent
averaged over the whole run (5 to 6 ms until 99% were live), so plan for at most 7
gateways there; with several tokens the server works on that many at once and the limit
is higher. Above `upstream_rpc_timeout_ms` (5 s) calls time out although the server is
working, and the circuit breaker opens: use more tokens or lower
`upstream_register_concurrency`. Expect the alert `YuzuGatewayUpstreamSlow` when agents
wait in line for more than about 5 minutes: a line of agents that waits for the server
looks the same as a slow server. No alert watches
`yuzu_gw_upstream_permit_refused_total{reason="wait_too_long"}`, which rises during
every large enrolment. While `yuzu_gw_agents_current` rises and the circuit breaker is
closed (`yuzu_gw_upstream_endpoint_state` is 0), let it run. With
`--agent-reregistration-proof=enforce` read "Agents whose first answer is lost" in the
[upgrade
guide](upgrading.md#behaviour-change-re-registering-an-already-enrolled-agent-can-require-proof-of-its-identity-wp01)
first.

A request whose process
is stopped (a reset stream, a closed connection) frees its permit or its place by
its exit. The wait is in `yuzu_gw_upstream_permit_wait_seconds`; held and waiting
permits are `yuzu_gw_upstream_permits_held` and `yuzu_gw_upstream_permits_waiting`
by class.

**How the gateway sizes its upstream calls.** Every upstream call is one HTTP/2
stream on a connection of the upstream channel. The server says how many streams it
accepts at once on a connection (`SETTINGS_MAX_CONCURRENT_STREAMS`, sent when the
connection starts and possibly changed later, RFC 9113 sections 6.5 and 6.5.2), and
the gateway must not open more (section 5.1.2): its HTTP/2 client refuses a call past
the limit itself (`too_many_streams`). For the C++ server the value is its
`--grpc-max-concurrent-streams` (128 by default), because the gateway-upstream
service shares the gRPC builder of the agent service.

The gateway reads the value from the server instead of assuming it. The channel
records what each of its connections declared, adds them up (one connection by
default, `pool_size`), and updates the total whenever the server sends new settings
or a connection goes down. The total is `yuzu_gw_upstream_server_max_streams` (0 when
nothing is known, or when the server declared no limit). From it the gateway works
out the permits in force (`yuzu_gw_upstream_permit_limit`):

- First it sets aside 61 streams for the lanes that take no permit: up to 10
  stream-status notifications, up to 50 Guardian forwards in flight, and one heartbeat flush
  (a Guardian forward that finds no free slot waits in the Guardian hold store; see
  [Guardian forward hold](#guardian-forward-hold)).
- If what is left covers the configured `register` and `inventory` pools together,
  they apply unchanged. At the C++ default of 128 and `pool_size` 1, 67 streams are
  left for 48 + 8, so nothing changes.
- Otherwise what is left is split between the two pools in proportion to their
  configured sizes: `register` gets (left x 48 / 56) rounded down and `inventory`
  the rest. Neither gets less than one permit or more than its configured size.
  The replay cap shrinks with `register` (half of it, by default). For example, a
  server that allows 100 streams gives `register` 33, `replay` 16 and `inventory` 6.
- A server that allows fewer streams than the 61 the other lanes need leaves one
  permit each, and the gateway logs a WARN (`The server allows <N> concurrent
  streams on the gateway's connections; ...`). The other lanes can then hit the
  server's limit too, and a failed stream-status notification counts against the
  circuit breaker as before. Raise the server's `--grpc-max-concurrent-streams`
  (not the channel's `pool_size`; see "Several connections per channel" below).
- Each change is logged (`Upstream permits in force: ...` or `Upstream permits
  lowered to the server's stream limit: ...`).

A lower limit takes nothing away: calls already holding a permit finish, and no new
permit is granted until fewer are held than the new limit. If the server lowers its
limit just as a call is granted, and the call is then refused with
`too_many_streams`, the call is not counted against the circuit breaker: nothing was
sent. The call hands its permit back, waits 10 ms (doubling up to 100 ms), and asks
for a permit again, so it waits in the queue like any other call until its deadline
(then the agent is told `UNAVAILABLE` and retries). Registration replays do the
same. Each refusal is counted in `yuzu_gw_upstream_rpc_errors_total` under
`code="too_many_streams"`.

There is nothing to configure for this. To give the gateway more upstream capacity,
raise the server's stream limit; raising `upstream_register_concurrency` above what
the server allows has no effect.

**Several connections per channel.** The server's limit applies to each connection on
its own, and the gateway's HTTP/2 client enforces it per connection, but the gateway
adds the limits of all the channel's connections together and sizes its permits from
the total, while each call goes to one connection, round-robin. With one connection
(the shipped default: `pool_size` 1 and one endpoint) the two agree. With more
(`pool_size` above 1, or several endpoints; the gateway logs a WARN at boot for such
a channel), one connection can be asked for more streams than the server allows on
it; the gateway then refuses the call itself (`too_many_streams`), and on the
stream-status lane, which does not retry, that counts against the circuit breaker.
At the shipped sizes (48 register and 8 inventory permits plus the 61 reserved
streams: 117) this stays below the C++ server's default limit of 128 per connection,
so it can only bite against a lowered server limit or raised permit settings. Several endpoints
are the shape ADR-2002 section 7g designs for, but a second server replica is not
supported (see "Several core replicas" under [What happens when the server restarts](#what-happens-when-the-server-restarts)),
so a deployment runs one server replica and keeps `pool_size` 1 and one endpoint. A second, smaller window exists even with one
connection: after it is lost, the gateway knows no limit until the server's
`SETTINGS` arrives on the new connection, so the permits go back to the configured
sizes (117 as above). Against a
server limit below that, the first burst after a redial can exceed it; the server
resets the excess streams (`REFUSED_STREAM`), and each counts as an ordinary failed
call (`code="stream_error"`). The C++ default of 128 leaves room. Per-connection
accounting is #6057.

**Upstream channel tuning** (read when the upstream channel configuration is parsed,
at start-up; set it in the `yuzu_gw` section of `sys.config`. No `YUZU_GW_*`
environment variable maps to it, so a compose deployment cannot switch it off
through the environment; it takes a `sys.config` edit):

| Key | Default | Valid values | Meaning |
|---|---|---|---|
| `upstream_tcp_nodelay` | `true` | `true` or `false` | Sets TCP_NODELAY on the gateway-to-server (upstream) gRPC channel. Without it, every upstream call with a request under about 64 KiB waited about 41 to 43 ms for Nagle's algorithm and the server's delayed ACK, which capped registration at about 24 agents per gateway per second (see "Registration rate per gateway"). Each upstream connection is opened with `{nodelay, true}` among its TCP socket options, for `http` and `https` endpoints alike (the options go to the TCP socket that TLS is then started on). An endpoint whose own `socket_options` (the optional fifth element of the endpoint tuple, see [The upstream client](#the-upstream-client)) already hold a `nodelay` entry keeps it, in either direction: a hand-set `{nodelay, false}` keeps Nagle on that endpoint. Other `socket_options` are kept. Existing `sys.config` files need no edit. It applies only to the upstream channel, not to the agent listener or the management channel. A value that is not a boolean logs a warning that names the key and uses the default `true` (the warning can appear more than once, because the configuration is parsed more than once at start). `false` leaves the endpoints as configured and logs nothing. Since 2026-10-11 nothing restarts the channel and the gateway logs no line about nodelay (an earlier release restarted grpcbox's `default_channel` at start and logged `Upstream channel default_channel: TCP_NODELAY on`; the `could not restart it with TCP_NODELAY` warning no longer exists). The option placement was checked in `yuzu_grpc_client_channel:gun_opts/2` and the default in `yuzu_grpc_client_config`; the effect on a live stack was one measurement, see the update under "Registration rate per gateway". |

**gRPC handler failure log** (read on every failure; set it in the `yuzu_gw` section of
`sys.config`. No `YUZU_GW_*` environment variable maps to it):

| Key | Default | Valid values | Meaning |
|---|---|---|---|
| `grpc_runner_warn_interval_ms` | 1000 | `0` to 3600000 | The shortest gap between two `gateway grpc handler <Method> failed` WARN lines on this node. `0` logs every failure. A value that is not a non-negative integer is read as 1000 **without a warning**, and a larger integer is read as 3600000 (an hour), so a typo cannot silence the log. A line that follows suppressed ones ends `(N similar failures not logged since the last line)`. |

**Management-pin refresh** (#5696; read once when the pin watcher starts; set it in the
`yuzu_gw` section of `sys.config`. No `YUZU_GW_*` environment variable maps to it):

| Key | Default | Valid values | Meaning |
|---|---|---|---|
| `mgmt_pin_refresh_ms` | 5000 | 100 to 3600000 | How often the `yuzu_gw_mgmt_pins` process re-reads every `{cert_file, Path}` entry of `mgmt_peer_pins`. It parses the PEM again only when the file's bytes changed (it compares a SHA-256 of the contents, not the modification time or size, so a new key of the same size copied with `cp -p` is still picked up), and publishes the pinned key for the management `auth_fun` to read. The `auth_fun` runs once per management stream and does no file I/O itself, so a stalled certificate volume stalls only the watcher, never a connection. The interval bounds how long a rotated server leaf is refused: until the next refresh the gateway still pins the old key, so a stream the server opens with its new leaf in that window gets `UNAUTHENTICATED` (`pin_mismatch`, fail closed). The server does not retry it: the commands it forwards in that window fail as `gateway_unauthenticated`, and commands after the refresh go through. The same tick refreshes the certificate expiry gauges (see [Certificate rotation and expiry](#certificate-rotation-and-expiry)). The pins are resolved once at start, before the listeners, so the first stream never waits for a refresh. A value outside the range, or one that is not an integer, **refuses boot** (`Refusing to start: invalid {yuzu_gw, mgmt_pin_refresh_ms}`). Not present in any shipped `sys.config`. |

**Management peer authorization** (#6016; read once at boot, before the listeners start; set
these in the `yuzu_gw` section of `sys.config`. No `YUZU_GW_*` environment variable maps to
them. How they work together is in [Authorizing the server by its
identity](#authorizing-the-server-by-its-identity)):

| Key | Default | Valid values | Meaning |
|---|---|---|---|
| `mgmt_peer_auth_mode` | `pin` (when the key is unset; the boot logs a WARN that it was defaulted). The shipped reference configs set `identity` | `pin`, `identity_or_pin`, `identity` | What admits the server on the management listener (`:50063`). `pin`: an SPKI pin from `mgmt_peer_pins`, as before #6016. `identity_or_pin`: the server identity URI SAN **or** a pin. `identity`: the server identity, **and** any pin that is configured. The shipped reference configs (`gateway/config/sys.config.prod`, `deploy/docker/reference-gateway-sys.config`) set `{mgmt_peer_auth_mode, identity}` with no pin, so a server key renewal needs no gateway action. **Set `pin` explicitly** if you use bring-your-own certificates, `--no-default-certs` or a server given its own `--cert`/`--key`: they carry no identity, and under `identity` every command is refused (`no_uri_san`). A `sys.config` of your own that does not set the key is `pin`, as before: the identity is never implied by a missing key, so an upgrade changes nothing until you set `identity_or_pin` or `identity`, and a configuration with no pins and no mode still refuses to boot on an exposed listener. The identity trusts the issuing CA's issuance policy, so do not use it behind a CA that lets a requester choose a URI SAN (see "What this changes about trust" below). Any other value **refuses boot** (`Refusing to start: invalid management peer authorization configuration`). `mgmt_peer_pins` (default `[]` in the shipped configs) **must be a list**, even for one pin (`[{cert_file, Path}]`); any other value refuses boot in every mode (`{bad_mgmt_peer_pins,V}`). |
| `mgmt_peer_identity` | not set (derived at boot) | a string or binary of exactly `yuzu://<install>/server`, where `<install>` is the upper-case SHA-256 of the install CA certificate with no colons | The identity the server's certificate must carry as a URI SAN. If unset it is derived at boot from the `cacertfile` of each management listener, **only if that file holds exactly one certificate**; a CA bundle, an empty, unreadable, half-written or absent file derives nothing, the identity stays unresolved and every peer that needs it is refused (`identity_unresolved`). Two management listeners that derive different values, and a value that is not in this form, **refuse boot**, and so does an identity over a `cacertfile` that is not demonstrably exactly one readable certificate (more than one, or empty, unreadable or half-written at boot) unless the mode is `identity` and at least one pin is configured (`identity_over_ca_bundle`). An explicit value that differs from the one derived from the listener's `cacertfile` boots, with a warning. Ignored in `pin` mode; the boot logs a warning saying so. |
| `mgmt_peer_denied` | `[]` | a list of `{serial, Hex}`, `Hex` being 1 to 40 hexadecimal digits in either case, no `0x`, no colons. A decimal serial is read as hex | Certificate serial numbers the gateway refuses in **every** mode, even when the certificate carries the identity or a pinned key (`revoked`). It is keyed on the serial and never on the key: the server re-issues its leaf over the same key, so a key-based entry would also refuse the replacement. Read at boot only. A malformed entry **refuses boot**; so does a list of more than 4096 entries. |
| `mgmt_crl_source` | not set (no CRL is read; the boot logs a WARN when the mode is `identity` or `identity_or_pin`; the shipped reference gateway config, `deploy/docker/reference-gateway-sys.config`, sets it) | `{url, "https://host:port/path"}`, `{url, Url, #{cacertfile => Path}}` or `{file, Path}` | Where the gateway reads the CA's CRL. The URL form fetches over verified TLS, trusting the management listener's `cacertfile` unless the three-element form names the CA that issued the server's HTTPS certificate; the URL host must be one of that certificate's names. Only `https` is accepted: no `http`, no userinfo, no fragment, no unknown option. Any defect refuses boot. Read at boot |
| `mgmt_crl_grace_s` | `86400` | an integer 0 to 604800 | How long past the CRL's `nextUpdate` the gateway keeps admitting before it refuses every stream as `revocation_stale`. Read at boot |
| `mgmt_crl_refresh_ms` | `5000` | an integer 1000 to 3600000 | How often the gateway fetches or re-reads the CRL (each fetch is bounded at 3 s). Each wait is shortened by a random 0 to 10 percent (down only, never longer), so a fleet restarted together does not poll the server in one burst; a withdrawal reaches a gateway within one `mgmt_crl_refresh_ms` of the server publishing it, plus the time the previous load takes (the next wait starts after the load). Read at boot |
| `mgmt_crl_max_validity_s` | not set (no bound). The shipped reference gateway config (`deploy/docker/reference-gateway-sys.config`) sets `691200` (8 days); `sys.config.prod` carries it as a commented example | an integer 3600 to 31536000 | The widest `nextUpdate` minus `thisUpdate` a CRL may carry. A validly signed CRL wider than this is refused `validity_too_long` and the CRL held stays in force. Without it a CRL with a far-future `nextUpdate` is believed until that date and keeps `YuzuGatewayMgmtCrlStale` quiet. The width is read from the CRL's own two dates and is **never compared with the gateway's clock**. Keep it above the widest CRL your feed publishes (a server that publishes 7-day CRLs backdated 300 seconds needs more than 7 days plus 300 seconds, or every CRL is refused); the Yuzu server publishes 48 hours. **A bound below the width of the CRLs the server publishes (172,800 s plus the 300 s backdate, so anything under about 173,100 s) refuses every CRL the server publishes and fails the management plane closed** (`revocation_unknown` once any held CRL expires, immediately on a restart). A float, or any other value, refuses boot. Read at boot |

**Heartbeat batching interval** (read by the heartbeat buffer at start; unlike
the replay keys above, it also has an environment override):

| Key | Environment override | Default | Valid range | Meaning |
|---|---|---|---|---|
| `heartbeat_batch_interval_ms` | `YUZU_GW_HEARTBEAT_INTERVAL_MS` | 1000 | 100 to 60000 | How often the buffered heartbeats are flushed in one `BatchHeartbeat` RPC. A value outside the range logs one warning that names the key and falls back to the default (INFERRED: the range check also applies to a value set through the environment override, because the override writes the same application key at start) |

The buffer also skips casting a verdict to the upstream client when the upstream
client's mailbox holds more than 100 messages. Those session ids are counted in
`yuzu_gw_heartbeat_verdict_dropped_total{reason="queue_full"}` and one DEBUG line
is logged; the sessions are listed again by later heartbeats (INFERRED). So
`queue_full` means either that the replay queue is at its cap or that the upstream
client has a message backlog.

**Heartbeat buffer bounds**

Application env keys read by the heartbeat buffer at start (set them in the
`yuzu_gw` section of `sys.config`):

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `max_heartbeat_buffer` | 10000 | not range-checked (use a positive integer) | Most sessions the buffer holds. The buffer keeps one entry per session, so this counts sessions, not heartbeats. When it is full, a heartbeat of a new session is dropped and counted in `yuzu_gw_heartbeat_buffer_dropped_total{reason="buffer_full"}`. |
| `max_heartbeat_buffer_bytes` | 67108864 (64 MiB) | 1048576 to 1073741824 | Most bytes (estimated) the buffer retains across a failed flush. When the buffer is over this cap, snapshots are dropped oldest first (`reason="snapshot_evicted"`); only when none is left is the oldest whole session dropped (`reason="buffer_full"`). A value outside the range logs one warning that names the key and falls back to the default. Do not set it below a few MiB: on a rig with the 1048576 minimum and 5 agents, `snapshot_evicted` kept rising after the server was back, because two snapshot-bearing heartbeats (about 0.8 MB each) landing in one 1 s flush window exceed that cap. The default 64 MiB was not observed to evict in the rig runs (see "Observed on a rig"). |

A flush is split into chunks of at most about 3 MiB (estimated), a fixed value
that is not configurable, and sends at most 8 chunks (about 24 MiB) per flush
cycle, also fixed; the rest stays buffered for the next cycle. A heartbeat larger
than the chunk limit after its snapshot is removed, or whose status tags exceed the
tag bounds (about 64 KiB for one key or value, about 256 KiB in total), is kept
without its status tags and counted (`reason="heartbeat_oversize"`, see "Heartbeat
Batching"). The bound is checked before the UTF-8 repair walk runs. What a stock
agent sends is far below it: at most 8 tags per plugin with a key suffix of at most
32 characters and a value of at most 64 bytes (read from
`agents/core/src/plugin_heartbeat_tags.hpp`), so about 70 KiB for 50 plugins
(arithmetic), plus about 25 `yuzu.*` tags and one list-valued tag of a few KiB. Size the byte cap for the largest backlog you want to
survive: each session's entry can carry a snapshot of several hundred KB (observed
on one rig, see "Known limits" below), so 64 MiB holds roughly 80 to 330 such
snapshots at once (arithmetic on the default and the observed 200 to 800 KB range,
not measured). See
[Heartbeat Batching](#heartbeat-batching).

**Bound on agent sessions being started** (application env keys; set them in the
`yuzu_gw` section of `sys.config`). Both are read when they are used, so a change
with `application:set_env/3` on a running gateway takes effect at once. That
change alone leaves no record: it is not logged, and it is lost when the gateway
next starts and reads `sys.config`. The change that leaves a record is the one
in `sys.config`; it takes effect when the gateway starts, so restart the gateway
for it, which disconnects every agent it holds, only if its agents can take
that: agents without the #5183 fix stay wedged after it. A value outside the valid range is logged when the gateway
starts; one set on a running gateway is not logged, and reads as the default.

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `owner_start_backlog_max` | 4000 | 0 to 1000000 | Most agent sessions that may be in the course of being started (a `Subscribe` has asked for the session's process and its registration is not yet decided) before the gateway refuses new `Register` calls. While the number is at or above this, a `Register` is answered `UNAVAILABLE` before anything is reserved or sent to the server, and counted in `yuzu_gw_register_refused_total{reason="owner_start_backlog"}`; the agent retries with its own growing delay. 0 switches the bound off. A value outside the range, or not an integer, reads as the default and is logged once when the gateway starts |
| `register_retry_hint_ms` | 5000 | 0 to 300000 | The retry delay the gateway puts on a `Register` it refuses for the bound above, in milliseconds, when the number of sessions being started is at the bound. The refusal carries it in the trailer field `x-yuzu-retry-after-ms` (decimal milliseconds; a field of the gateway's own, not gRPC's retry pushback field). When more sessions are being started than the bound, the delay is longer in the same proportion (twice the bound, twice the delay), and never above 300000 (the agent's longest reconnect delay). It is also the least delay given with a `Register` refused because the server cannot be reached or because its deadline passed in the queue (a random value up to three times this, never above 300000). 0 sends no field on any refusal, including the turns of "Upstream call permits": do not set 0 before a large enrolment, because refused agents then return after 1 to 3 s. A value outside the range, or not an integer, reads as the default and is logged once when the gateway starts |

Every agent session is started through one supervisor process and then one
registry process. When either is behind (a fleet reconnecting faster than the
gateway can start sessions, or one of the two held up), sessions wait longer to
start; an agent whose connection ends while its session waits registers again,
and the start it left is dropped when the gateway reaches it. With the bound the
gateway stops taking new registrations until it has caught up, so the
registrations it does take are finished while their agent still waits. A
`Subscribe` is never refused for this bound (its `Register` was already accepted
by the server), so the number can pass the bound by the registrations admitted
just below it.

What is counted, and for how long. A session being started is counted from the
moment its `Subscribe` asks for it until its registration is decided, and it
stays counted for as long as that `Subscribe` is still waiting. While the agent
supervisor is held up, that is for as long as the hold-up lasts: if the bound is
met, the sessions waiting for the supervisor keep it met and new `Register`
calls stay refused. While the registry is held up, a start stays counted for at
most the registration wait (35 s, a fixed value in the code) and then leaves the
count whether or not the registry has handled it; if refusals stop while
`yuzu_gw_process_mailbox_len{process="registry"}` stays high, the registry is
the cause. A session whose `Subscribe` stream has ended (its agent gave up) is
no longer waited for: it leaves the count when the gateway reaches it and finds
the stream gone (`yuzu_gw_agent_stale_starts_total`), or, once it is more than
two minutes old, at a later `Register` (the gateway looks for such sessions when
it checks a `Register` against the bound, not on a timer). The gateway does not
reopen for sessions that are still waited for. While the agent supervisor is
held up, agents whose session starts are waiting keep their connections and
their heartbeats are accepted (see [Heartbeat admission](#heartbeat-admission)):
they are served when the supervisor resumes and do not register elsewhere in the
meantime, and, while the bound is met, new `Register` calls are refused. If the
supervisor does not resume, restarting the gateway releases them and disconnects
every agent the gateway holds, so restart it only if its agents can take the
disconnect: agents without the #5183 fix stay wedged after it. The number itself
is exported as `yuzu_gw_owner_starts_inflight`, and the alert
`YuzuGatewayOwnerStartBacklogShedding` fires once refusals have been counted in
every 2-minute window for 3 minutes (see [its
runbook](metrics.md#yuzugatewayownerstartbacklogshedding) for what that is at a
15 s scrape).

What the bound does not do. It does not promise that a registration it let
through is served: an agent that gives up before its turn has its session
dropped, as above. It is one number for the whole gateway, not a limit per
agent or per connection (the per-connection session cap below is separate, and
a session being started holds one of its connection's slots). It limits the
sessions that wait to be registered in this gateway and announced to the
server, not the `Register` calls the server is asked to serve: the upstream
call permits limit those. And it is not what refuses a fleet that only
reconnects fast, as the next paragraph says.

The bound is a guard for the case where one of those two processes stops or
stalls; it is not a throttle. A fleet that only reconnects fast, with both
processes running, keeps a few hundred sessions being started, more when TLS
handshakes take all of the gateway's CPUs, and stayed below the default in
fleet tests; what refuses it first, if anything does, is the register queue to
the server (a wait that would be too long, or `upstream_register_queue_max`,
under "Upstream call permits"), which this setting does not change. The value mostly sets how much is waiting for the
registry when a held supervisor resumes, not how long the fleet takes to return: lower it only if
the registry falls behind at that moment
(`yuzu_gw_process_mailbox_len{process="registry"}`). With the bound off (0),
nothing limits the starts that queue while the supervisor is held, and the
registry is far further behind when it resumes. Leave the bound on.

A refused `Register` tells the agent how long to stay away
(`register_retry_hint_ms`). An agent of this release waits at least that
long before it registers again, and adds a random part (up to a tenth of it, at
least up to 3 s); an agent that does not know the field ignores it and retries with its own growing delay, as
before. The default gives the gateway 5 seconds for one bound's worth of
starts, which it meets when it starts 800 sessions a second or more. A
`Register` refused because the queue to the server is too long, or because the
server cannot be reached, carries the field too (see "Upstream call permits"). One
refused for a reason that waiting does not cure (an invalid agent id, a full
connection, a failed upstream call) carries none. A
session whose `Subscribe` stream is already gone when its start is reached is
dropped before it registers anything, and counted in
`yuzu_gw_agent_stale_starts_total`.

**Per-connection session cap** (application env keys; set them in the `yuzu_gw`
section of `sys.config`; both are read once, when the registry process starts, so
a change needs a gateway restart):

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `max_sessions_per_connection` | 8 | 1 to 1000 | Most session slots one gRPC connection may hold. Each unexpired reservation row (a `Register` that was admitted and is not yet answered by the server, see below) is one slot, including the registering agent's own in-flight reservations. Another agent's live row counts one, and so does another agent's session that is being started (its `Subscribe` has taken the pending row and is still waiting for the session's process to register; a session whose `Subscribe` stream has ended does not count); another agent's committed pending row (registered and not yet subscribed) counts one only if that agent has no reservation in flight. The registering agent's own live row and committed pending row never count, because a commit supersedes them, and the `Subscribe` path leaves out all of that agent's own rows. A `Register` is admitted while fewer than the cap of those slots are held, so a connection holds at most the cap of counted slots plus the registering agent's own live row and committed pending row; the stored rows can briefly exceed that by the committed pending row of an agent that has a retry in flight, which its commit removes. A slot is reserved inside the registry process, which handles one call at a time, when a `Register` is admitted and before it is proxied to the server, so N concurrent `Register` calls on one connection, whether they carry one agent id or several, admit at most the cap and nothing beyond it is proxied (a retry made while an earlier `Register` of the same id is in flight uses one more slot until that one is released or committed). The reservation row is turned into the pending row by a commit step once the server accepted the registration; it is released if the proxied `Register` fails or is not accepted, and a handler that is killed while its `Register` is proxied (the client reset the stream, the call's deadline passed, the connection closed) has its reservation released promptly by a guard process that watches the handler. The pending time to live (120 s, swept every 60 s) is the backstop for a kill in the short windows before the guard exists and between the release and the commit. Over the cap, a `Register` is answered `UNAVAILABLE` (14) and a `Subscribe` is refused with `UNAVAILABLE` (14); both are counted in `yuzu_gw_session_limit_rejected_total` and logged as a warning at most once per second that names only the cap. A value outside the range falls back to the default and logs one warning that names the key. |
| `dead_connection_grace_ms` | 15000 | 0 to 120000 | How long the reserved and pending rows of a connection that went down stay takeable. The registry monitors each connection once; when it goes down its rows are not dropped at once, so that a `Subscribe` on a reconnected channel can still take a pending session after the connection was closed with a GOAWAY. Without the grace, a released agent v0.13.0 or v0.14.0-rc6 would be answered `NOT_FOUND` and wedge (INFERRED from bug #2182, see "Agent dependency"; not run for this key). When the grace has passed, the reserved and committed pending rows that the connection's index names are deleted, each by its key (the cost is that connection's rows, never a scan of the pending table), so a client that reconnects over and over neither starts again below the cap nor leaves its stored registration requests to wait for the time to live. A row that a handler stored and has not committed yet is in no index and survives the removal: it is removed when its own commit finds the connection down and monitors it again, or by the pending time to live sweep (120 s time to live, swept every 60 s) if its handler died (read from the code and its eunit tests, not rig-run). `0` drops them at once. A value outside the range falls back to the default and logs one warning that names the key. |

The cap exists so that one connection cannot hold many pending sessions with large
snapshots and, while the upstream is not draining the heartbeat buffer, push other
agents' snapshots out of a full buffer first. OBSERVED by a security review probe
against the real application with a fake upstream that was not draining: all the
other agents' snapshots were evicted; the same probe did not reproduce it with a
healthy upstream. A stock agent holds one session per connection (INFERRED from the
one-connection-per-agent rule under [Heartbeat admission](#heartbeat-admission)), so
deployments sit at 1 of 8 and the default is not expected to matter for the
supported topologies. An L4 balancer or proxy that multiplexes several agents onto
one HTTP/2 connection to the gateway would reach the cap, and the `Register` calls of
those agents would be answered `UNAVAILABLE` (so would a refused `Subscribe`).
Putting several agents on one backend connection is not a supported topology (see
"Supported topologies"); raising the key does not make it one, because the agent
listener's 32 concurrent streams per connection also apply, and heartbeat admission can
no longer tell the agents apart.

The live and the pending counts come from per-connection indexes that only the
registry process writes. The sessions being started are read from a third
per-connection table, which the `Subscribe` handlers write: each writes its entry
as soon as it has taken its pending session, and the session holds that slot
until its live row is written. Between the take and the entry the session is in
neither table (residual (3) below). A count costs the rows of that connection,
never a scan of the pending table.
The count is released on every path that ends a session: deregister, supersede, a
session process that died, a session being started that was refused or whose
`Subscribe` stream ended, the pending time to live (120 s), and a connection that
went down (after the grace above).

A repeated `Register` of the same agent id on the same connection leaves exactly
one committed pending row: the one with the newest stamp (of equal stamps, the last
commit handled). A `Register` whose commit finds its own row already gone, or a
newer committed row of the same agent (it was superseded), is answered
`UNAVAILABLE` (14, "Registration superseded by a newer registration") and logged at
INFO as `Register superseded by a newer registration` (the line carries no request
and no agent id), and leaves no row of its own. That answer used to be `INTERNAL`
(13, `registry_unavailable`, a WARN line); `registry_unavailable` now stays for a
registry that cannot be reached (a missing table, a timeout) and for a row lost
with a registry restart. The agent registers again: the agent retries any
non-OK `Register` status with its reconnect backoff (read from
`agents/core/src/agent.cpp`; the delay itself is not stated here). The server may
hold a session for that refused `Register` that nobody subscribes to (INFERRED
from the code).

Review history. Two independent security reviews found two gaps in an earlier form
of the cap, both with probes against the real application and a fake upstream, not
on a rig. First, the same agent id repeating `Register` without `Subscribe` stored
unlimited pending sessions (OBSERVED: 40 accepted with a cap of 8; 150 `Register`
calls with 3.5 MB payloads held 510 MiB until the 120 s pending time to live).
Second, the early check was not atomic with the step that stores the pending
session (OBSERVED: with 200 concurrent `Register` calls, about 121 passed the check
and were proxied to the server while 8 pending rows were stored, so about 113
server sessions per burst never subscribed). The later review rounds found three
more, all fixed in this change: two `Register` calls of one agent id that committed
together could leave no pending row (fixed by the commit rule above); the pending
rows of a closed connection stayed until the time to live (fixed by the grace);
and counting pending rows scanned the whole pending table (fixed by the
per-connection index). An adversarial review by two external models then found
that the atomic reservation did not bound concurrent `Register` calls that carry
one agent id: the registering agent's own reservations were left out of the count,
so all of them were admitted and proxied to the server (both reviewers reproduced
it with probes against the real application and a fake upstream, not on a rig: 20
of 20 and 300 of 300 admissions at cap 8). It is fixed in this change: each
in-flight reservation counts, the handler-level test makes 20 concurrent same-id
calls at cap 8 and sees exactly 8 reach the upstream call and 12 answered
`UNAVAILABLE`, and the rig passes below ran earlier code and did not exercise it
(the 200 concurrent calls of pass 5 used distinct ids).

OBSERVED on a rig (pass 5, build `e3cf6b38a`, default cap 8, one probe connection,
20 real agents live): 9 distinct agent ids registered one after the other, the
first 8 accepted and the 9th refused `UNAVAILABLE`, and after the 8 sessions were
closed the cap was reached again exactly (no leaked slot); the same agent id
registering 40 and then 120 times with a 1 MiB payload each left one pending row
at every sample; 200 concurrent `Register` calls with distinct ids on one
connection admitted 8, refused 192, and 8 of them reached the server (the same
probe on the previous code, `ab01f4f2f`, admitted 8 but let 153, 157 and 153
through to the server in three runs). The pending index, the same-agent commit
rule and the grace (commits after `e3cf6b38a`) were checked by eunit, dialyzer,
Common Test and scratch probes against a fake upstream, NOT run on a rig.

Residuals, stated as they are: (1) a handler that dies between inserting its
pending row and committing it leaves one row with no index entry; it is not
counted by itself (its reservation is), and the pending time to live sweep removes
it. The same holds for a row of a connection that went down before that row was
committed: the removal after the grace follows the connection's index, so that
row stays until its own commit finds the connection down or the sweep removes it. (2) A reserve call that times out at 5 s can leave a reservation until the time
to live. (3) A `Subscribe` can be refused (at its quota check or at the live insert)
because of the brief gap between its taking the pending row and its entry among the
sessions being started: a slot is free for that moment and
another `Register` can take it; the agent retries (INFERRED: about 2 s later) and no
proxied `Register` is left without a pending row. (4) The count for a connection
can be one too high for a moment while one of its sessions is being started, so a
`Register` or `Subscribe` on that connection can be refused one slot early; the
agent retries. (5) Behaviour with real agents
near the cap and with an L4 forwarder multiplexing agents was not run, and the
default of 8 is a chosen value, not one derived from fleet data.

**What counts as a failure.** The breaker counts calls that failed because of the
server or the path to it: no connection, a timeout, and every gRPC status except the
five that say the request itself was wrong. `INVALID_ARGUMENT`, `NOT_FOUND`,
`ALREADY_EXISTS`, `FAILED_PRECONDITION` and `OUT_OF_RANGE` are the server answering
correctly, so they leave the breaker as it is: not a failure, and not a success either
(they do not reset the run of consecutive failures or close a half-open breaker).
One more answer is neutral in the same way: the server's uniform refusal of a re-registration that shows no proof of the agent's identity (`--agent-reregistration-proof=enforce`: `UNAUTHENTICATED` with the exact message `re-registration requires proof of the agent identity`). It is one caller's refusal from a healthy server, so refusals of that kind, however many, never open the breaker for the whole gateway and a refused half-open probe leaves it half open. Any other `UNAUTHENTICATED` answer (for example the server's gateway-peer guard refusing this gateway) is still counted. `PERMISSION_DENIED`, other `UNAUTHENTICATED` answers and `RESOURCE_EXHAUSTED` are counted;
`RESOURCE_EXHAUSTED` because it is the only brake the gateway has until the server sends
explicit backpressure.

A timeout counts only when the call had its full time: `upstream_rpc_timeout_ms`, or 5 s
when that is set higher. A `Register` or an inventory report that waited in the permit queue can
be left with less than that before its agent's own deadline; when such a short call times out,
the agent gave up, not the server, so the breaker is left as it is (neutral, like the answers
above). It is still counted in `yuzu_gw_upstream_rpc_errors_total`. Every other failure of a short
call, such as a refused connection, counts as usual.

**Circuit breaker tuning** (the breaker the replay and the other upstream calls
share; read once when the upstream client starts, and each key has an environment
override, unlike the replay keys above. All three are range-checked: the failure
threshold (1 to 1000) and the two reset timeouts (100 to 3600000 ms). A bad value
logs a WARN that names the key and takes the default; the effective maximum is
never below the base, see the max row):

| Key | Environment override | Default | Meaning |
|---|---|---|---|
| `circuit_breaker_failure_threshold` | `YUZU_GW_CB_FAILURE_THRESHOLD` | 5 (valid range 1 to 1000) | Consecutive failed upstream calls that open an endpoint's breaker. This and the two timeouts below apply to EACH endpoint's breaker independently (with several upstream endpoints each has its own failure count and backoff; see [Per-endpoint circuit breakers](#per-endpoint-circuit-breakers)). A value that is not an integer in 1 to 1000 logs `Invalid circuit_breaker_failure_threshold value <V> (expected an integer in 1..1000); using 5` and takes the default; before this check a threshold of 0 opened the breaker on the first failure. An environment override that is not an integer is ignored with the `ENV override` line, as for the timeouts (INFERRED from the code and unit tests, not run on a rig). A failed stream-status notification (CONNECTED or DISCONNECTED) sent while the breaker is closed counts by the same rule as a failed `ProxyRegister` or `ProxyInventory` (see "What counts as a failure" above), and so does a success after failures: it clears the failure count (since #5695 it starts no registration replay; before #5695 it replayed the registrations). A Guardian forward counts too, against the breaker of the endpoint it went to, but only for no connection, a lost connection and a timeout of the event's first send, not for an answered error status (see [Guardian forward hold](#guardian-forward-hold)); a heartbeat batch does not. While the breaker is not closed the notifications are held, not sent (the head held one is the half-open probe), and an answer to a notification sent before the breaker last opened does not count against the breaker, although its notification is still retried or retired as usual (INFERRED from the code and unit tests, not run on a rig) |
| `circuit_breaker_reset_timeout_ms` | `YUZU_GW_CB_RESET_TIMEOUT_MS` | 10000 (valid range 100 to 3600000) | How long an endpoint's breaker stays open the first time before it goes half open and allows one probe: a call-path RPC or, when stream-status notifications are held, the head held notification. A successful probe closes the breaker. Since #5695 that starts no registration replay; before #5695 it started the registration replay of every agent the node holds (OBSERVED on a rig). A value that is not an integer in 100 to 3600000 (0, a negative number, a float, a string, more than an hour) logs a WARN that names the key (`Invalid circuit_breaker_reset_timeout_ms value <V> (expected an integer in 100..3600000); using 10000`) and takes the default. The floor is 100 because the probe is timer driven: 0 would stay 0 and make the half open probe a hot loop forever, and a base or cap of 1 ms would still give a probe loop of about 1000 attempts a second. An environment override that is not an integer never reaches that check: `yuzu_gw_app` logs `ENV override: <VAR> has invalid value '<value>', ignoring` and the `sys.config` value (or the default) applies. An environment override that is an integer is stored and checked against the same range when the upstream client starts, so only an out-of-range integer produces the WARN above. A value above 3600000 does not clamp to one hour: it takes the default 10000, with the WARN (INFERRED from the code and unit tests, not run on a rig) |
| `circuit_breaker_max_reset_timeout_ms` | `YUZU_GW_CB_MAX_RESET_TIMEOUT_MS` | 30000 (valid range 100 to 3600000; 300000 before #5695) | Cap on the open duration of each endpoint's breaker, which doubles each time a trip or a failed probe reopens the breaker (10 s, 20 s, then 30 s with the defaults) and returns to the first value when a probe succeeds. 30 s means a server that comes back is used again within about 30 s, while a server that stays down gets one probe (a held notification or a proxied call) twice a minute; the `YuzuGatewayUpstreamCircuitOpened` alert relies on reopens at least every few minutes (its 5-minute window), so an operator who raises the cap above about 4 minutes must widen that rule with it. An invalid value takes the default 30000 with a WARN that names the key (`Invalid circuit_breaker_max_reset_timeout_ms value <V> (expected an integer in 100..3600000); using 30000`), and an environment override that is not an integer is ignored with the `ENV override` line, both as for the reset timeout; a value above 3600000 takes the default, not the limit. When the base is above the cap the effective cap is the base and one WARN is logged, with a different text for each case. An operator-set valid cap below the base logs `circuit_breaker_max_reset_timeout_ms (<Max>) is below circuit_breaker_reset_timeout_ms (<Base>); using <Base> for both`. A cap that is not set, or was rejected as invalid (the default applies), logs `circuit_breaker_reset_timeout_ms (<Base>) is above the default circuit_breaker_max_reset_timeout_ms (<Max>, not set or rejected); the maximum backoff is raised to <Base>. Set circuit_breaker_max_reset_timeout_ms to choose it.` |


**`YUZU_GW_ADVERTISE_ADDR`** (env var only, no `sys.config` key — consumed by
`deploy/docker/gateway-entrypoint.sh` before the BEAM starts, not by
application code): overrides auto-detection of this node's own advertised
distribution address. Needed on a bare-VM/multi-NIC host or a container
behind NAT where auto-detection is ambiguous or wrong; every gateway node
otherwise auto-detects it with zero configuration under Docker Compose.

Auto-detection order (first success wins — useful when debugging why a
container picked a surprising address):
1. `YUZU_GW_ADVERTISE_ADDR` itself, if already set — wins outright.
2. Resolve `YUZU_GW_SEED_DNS_NAME` (default `gateway`) to A records and
   intersect them with this container's own local interface addresses —
   "which of the addresses my peers would also see is mine."
3. Resolve this container's own hostname to an address.
4. Default `127.0.0.1` (matches the pre-`#4555` single-node behavior).

See `deploy/docker/gateway-entrypoint.sh` for the exact logic.

### Idle memory and CPU: the VM settings

The release's `vm.args` (from `gateway/config/vm.args.src`, used by every image and
package) sets six Erlang VM flags for a node whose agents are mostly idle. They tune
the VM's own allocators and schedulers. The flags are accepted and applied the same
way on the Alpine (musl) image and on glibc builds; what the C library does with
memory the VM gives up is not the same (see "Glibc and musl" below).

| Flag | What it does | Why |
|---|---|---|
| `+MHsbct 8` | A process heap larger than 8 KiB gets a carrier of its own, mapped from the OS, up to 256 per scheduler allocator instance. Past that the carrier comes from the C library's `malloc`. A freed carrier is cached briefly before it is unmapped. | A heap that grew for a moment (a registration, a large command) does not leave its pages held in a shared carrier. |
| `+Muacful de` | Free blocks in poorly used pooled carriers are handed back to the OS (off by default; `de` uses the VM's chosen limit). Since 2026-12-07 this also covers the binary and ETS allocators. | Returns memory the VM still holds but no longer uses. |
| `+Mumadtn true` | Pages are handed back with `madvise(MADV_DONTNEED)` rather than the default `MADV_FREE`. | On Linux a `MADV_FREE` page stays counted in resident memory until the host is short of memory, so the cgroup and RSS would not show the return. |
| `+sbwt none`, `+sbwtdcpu none`, `+sbwtdio none` | Normal, dirty CPU and dirty I/O schedulers go to sleep as soon as they run out of work instead of spinning first. | With tens of thousands of quiet connections the spinning is most of the gateway's idle CPU. |

The file also sets `+MBlmbcs 512` and, since 2026-12-07, leaves the binary and ETS
allocator strategy at the VM default (it no longer sets `+MBas aobf` and `+MEas aobf`);
the reason and the measurement are under "What a pass cannot return".

*What the figures cover.* They come from a development build with the kTLS transport
and hibernating idle connections, not this release's configuration, on one Linux host
with 16 schedulers (glibc, OTP 28.4.2) with idle TLS agents. The direction carries over; the
absolute per-agent figures do not. They are single-host figures, not sizing figures,
and they are idle steady state: size container memory limits for the storm peak, not
for them. The Alpine image has not been measured.

- *Memory (2026-11-04, two runs, the whole set above together).* About 42 KiB per
  agent at 5,000 agents and about 35.5 KiB at 20,000, all-in (the process's own memory
  plus the gateway's share of kernel memory). `+MHsbct 8` alone did most of it: 76.0
  to 43.0 KiB at 5,000 (two runs, 2026-11-03). Adding `+Muacful de` and `+Mumadtn
  true` showed no further measurable saving on top of it.
- *CPU (2026-11-04, two runs each).* At 20,000 idle agents, turning busy-wait off took
  gateway CPU from 1.45 to 0.65 cores. Memory and the time for all 20,000 agents to
  reconnect after a mass drop (about 24 s) did not change. Command round-trip time
  did not change either (p50 about 1.4 ms), measured one command at a time, about 4
  per second, at 20,000 agents. A gateway with few agents and bursty fan-out was not
  measured.
- *After a drop.* Two minutes after all 20,000 agents dropped and reconnected, memory
  (all-in) was still 15 to 26 percent above its level before the drop, with these
  flags, and had not recovered at five minutes (measured before the settled
  follow-up pass of "Giving memory back after a drop", which has been measured at
  5,000 agents only). The busy-wait flags were compared:
  two runs with busy-wait on and two with it off stayed above the pre-drop level by
  the same amount, within run-to-run spread. No run without the allocator flags
  exists, so it is not known whether they change this. These figures were also
  measured with `+MBas aobf` and `+MEas aobf`, which this release no longer sets
  (see "What a pass cannot return"); at 20,000 agents the drop has not been
  re-measured without them. See "Giving memory back after
  a drop".
- *Bursts.* With `+MHsbct 8`, garbage collection of process heaps larger than 8 KiB
  costs more CPU during bursts: a synthetic burst over 20,000 processes whose heaps
  grew past 8 KiB at once was about 8 times slower on glibc and up to 13 times on musl
  (2026-11-05); a burst of small heaps was not slower. This has not been measured on
  the gateway itself.
- *Glibc and musl.* Carriers past the cap above come from the C library's `malloc`,
  and how that memory returns depends on it. On glibc it returns through the
  `malloc_trim` pass of `yuzu_gw_mem_reclaim`, which is built only for glibc (see
  "Which builds trim"). On Linux `MADV_DONTNEED` takes pages out of resident memory
  when it is called; other systems may treat it as a hint.

*Running without a flag.* This replaces the whole file; you cannot subtract one flag.
The release ships `vm.args.src`, and the start script renders it at every boot into
`releases/<version>/vm.args`, filling in that boot's advertise address and cookie. A
copy of `vm.args.src` as it is will not do for the container image (its `-name` still
holds `${YUZU_GW_ADVERTISE_ADDR:-...}`), and a copy of a running node's rendered
`vm.args` freezes that node's address and cookie. Write the full file, delete the flag,
and set `VMARGS_PATH` to it. Where the start script renders the file (the systemd
package, or a `.src` beside it, both below), the file name must have an extension, for
example `vm.args`: a name without one, such as `gwargs`, is rendered to `gwargs.` and
gets no `.orig`. What the start script then does depends on how the gateway is started
(relx 4.10.0 `extended_bin`):

- *Container image* (the default Alpine image, `Dockerfile.gateway`).
  `RELX_REPLACE_OS_VARS` is not set, so a plain file is used as it is, with no
  substitution. Use the `.src` route below instead: mount your file as
  `<file>.src` with `-setcookie ${YUZU_GW_COOKIE:-}`, as the shipped file has, into a
  directory the gateway's user can write (the render writes `<file>` beside it), and
  set `VMARGS_PATH` to `<file>`. The entrypoint checks `YUZU_GW_COOKIE` before the VM
  starts (32 to 255 characters from `[A-Za-z0-9._~+=-]`, not starting with `-` or
  `+`, not containing the published default) and refuses to start without a good one
  (the dev/CI override `YUZU_GW_ALLOW_DEFAULT_COOKIE=1` instead swaps an unset or
  default value for a random per-boot one, and lets through a cookie that contains the
  published default anywhere but at the start); the render then puts that same checked
  value into the file. The chiselled image (`Dockerfile.gateway.chisel`) has no
  entrypoint and so no check before the VM starts: there only the in-VM guard applies,
  after distribution is listening (see "Distribution Cookie (Required in
  Production)"). The render creates `<file>` under the container's umask, which
  leaves it readable by every account (`0644`): create it first as an empty file owned
  by the gateway's user with mode `0600` (the render keeps an existing file's mode), or
  keep the directory itself at `0700`. The entrypoint's check reads only the
  variable, never your file: a literal `-setcookie` in a plain file is not checked
  before the VM starts, and only the gateway's in-VM check refuses a weak one, after
  distribution is already listening. If you must keep a literal, make it meet the same
  rule (for example `openssl rand -hex 32`) and set `YUZU_GW_COOKIE` to the same value,
  or the entrypoint refuses to start.
- *systemd package.* The unit sets `RELX_REPLACE_OS_VARS=true`, so the first boot
  copies the file to `<file>.orig` and renders it from that copy at every boot, which
  needs the directory to be writable. The unit allows writes only under
  `/var/log/yuzu` and `/opt/yuzu_gw`, so put the file under `/opt/yuzu_gw`, not
  `/etc/yuzu`. `${YUZU_GW_COOKIE}` and `${YUZU_GW_ADVERTISE_ADDR:-...}` are filled in
  from the environment, as in the shipped file. Edit the `.orig` copy afterwards, and
  only as `yuzu-gw`, for example
  `sudoedit -u yuzu-gw /opt/yuzu_gw/custom/vm.args.orig`: a change to the file itself
  is overwritten at the next boot. The unit's pre-start check applies the same rule
  to `YUZU_GW_COOKIE` in the environment, with no dev/CI override, and never reads the
  file: keep `-setcookie ${YUZU_GW_COOKIE:-}` in the `.orig` copy, and if you write a
  literal there instead, it must meet the same rule and equal `YUZU_GW_COOKIE`.
- *Either.* If `<file>.src` sits beside the file, the start script renders it into
  `<file>` at every boot, whatever `RELX_REPLACE_OS_VARS` says, and the directory must
  be writable. That keeps a literal cookie out of the file you keep.

In every case the file the gateway reads holds the distribution cookie: where the
start script renders it (the `.src` route, and the systemd package) the boot writes the
real value of `${YUZU_GW_COOKIE}` into it, and in a plain container file you write it
in yourself. Rendering rewrites the existing file in place, so the
file keeps the owner and mode it already had; the unit's `UMask=0027` covers only files
the gateway creates. Other local users could read the cookie from a file left readable.
So the file and its `.orig` or `.src` copy must be owned by `yuzu-gw` with mode `0600`
(or `0640`, group `yuzu-gw`). The render also needs `yuzu-gw` to own the file and its
directory: a root-owned file makes the boot fail with a permission error. The packages
give `yuzu-gw` the whole of `/opt/yuzu_gw`, so the service account controls that tree;
write every file there as `yuzu-gw`. For the systemd package, for example (`vm.args` is
the file you wrote and `/opt/yuzu_gw/custom` an example directory; adjust both):

```bash
sudo -u yuzu-gw sh -c 'umask 077 && mkdir -p /opt/yuzu_gw/custom && chmod 0700 /opt/yuzu_gw/custom && rm -f /opt/yuzu_gw/custom/vm.args && cat > /opt/yuzu_gw/custom/vm.args && chmod 0600 /opt/yuzu_gw/custom/vm.args' < vm.args
# only if you keep a .src beside it:
sudo -u yuzu-gw sh -c 'umask 077 && rm -f /opt/yuzu_gw/custom/vm.args.src && cat > /opt/yuzu_gw/custom/vm.args.src && chmod 0600 /opt/yuzu_gw/custom/vm.args.src' < vm.args.src
```

The `< vm.args` redirect is opened by your own shell, so the source file can stay where
you wrote it; every file operation under `/opt/yuzu_gw` runs as `yuzu-gw`, and the new
files are `yuzu-gw`-owned with mode `0600`. Never run a root command of any kind on any
path under `/opt/yuzu_gw`, including an editor, `tee`, a shell redirect, `install`,
`chown`, `chmod` or `cp`. A `.orig` the gateway creates on first boot is already owned
by `yuzu-gw` with a mode limited by the unit's umask and needs no step; to tighten a
mode later, run it as the owner, for example
`sudo -u yuzu-gw chmod 0600 /opt/yuzu_gw/custom/vm.args.orig`.

Then set `VMARGS_PATH=/opt/yuzu_gw/custom/vm.args`. Under systemd the unit
(`deploy/systemd/yuzu-gateway.service`) reads `EnvironmentFile=-/etc/yuzu/gateway.env`,
so add the line `VMARGS_PATH=/opt/yuzu_gw/custom/vm.args` there (or set
`Environment=VMARGS_PATH=...` in a drop-in from `systemctl edit yuzu-gateway`), then
run `sudo systemctl restart yuzu-gateway`. `VMARGS_PATH` is only a path, so a drop-in
is fine for it, but never put `YUZU_GW_COOKIE` in a drop-in: drop-ins are
world-readable. `YUZU_GW_COOKIE` belongs in `/etc/yuzu/gateway.env` (`root:yuzu-gw`,
mode `0640`). In a container, mount the `.src` copy as a secret readable only by the
gateway's user, into a directory that user can write (see the container bullet above).
Keep the file out of version control.

An upgrade never updates that file, so it also misses flags a later release adds. If
you see more CPU during reconnect bursts, `+MHsbct 8` is the flag tied to it; the
busy-wait flags showed nothing harmful in the measurements above.

### The upstream client

The gateway calls the server's `GatewayUpstream` service (registration, inventory, heartbeat
batches, stream-status notices, Guardian forwarding) with its own unary gRPC client,
`yuzu_grpc_client`, over a **channel** of HTTP/2 connections opened by gun
(`yuzu_grpc_client_channel`). Before 2026-10-11 this hop was grpcbox, configured in
`{grpcbox, [{client, ...}]}`; the wire protocol, the protobuf contracts and the server are
unchanged, and the value moved without changing shape (see *Upgrade notes by release* in
[Upgrading](upgrading.md#the-upstream-channel-moves-to-upstream_client--breaking)).

The channels are the `upstream_client` entry of the `yuzu_gw` application:

```erlang
{yuzu_gw, [
    {upstream_client, #{channels => [
        {default_channel,
         [{https, "yuzu-server.example.com", 50055, [
              {cacertfile, "/etc/yuzu/certs/default-ca.pem"},
              {certfile,   "/etc/yuzu/certs/default-gateway.pem"},
              {keyfile,    "/etc/yuzu/certs/default-gateway.key"},
              {verify, verify_peer}]}],
         #{pool_size => 1}}
    ]}}
]}
```

A channel is `{Name, Endpoints, Options}`. The registration, inventory and heartbeat code
calls the channel named **`default_channel`**, so that name is required. An endpoint is
`{http | https, Host, Port, SslOptions}`, or the same with a fifth element, a map whose
`socket_options` (a list) go to the TCP socket. `SslOptions` are Erlang `ssl` client options,
handed on unchanged; `http` is plaintext HTTP/2 (the lab and UAT posture), `https` is TLS
with ALPN `h2`. The shipped `sys.config.prod` is the mutual-TLS reference.

**What is acceptable for production:** `https`, `{verify, verify_peer}`, a CA-pinned
`cacertfile` (or `cacerts`) of the endpoint's own, and a client certificate and key
(`certfile` and `keyfile`): mutual TLS. Everything else (plaintext `http`, `https` without
those) is a dev or UAT posture, and the gateway refuses the unsafe half of it at boot (see
"What the gateway refuses at boot" below). A channel is one scheme: it may not list both
`http` and `https` endpoints.

| Channel option | Default | Meaning |
|---|---|---|
| `pool_size` | 1 | HTTP/2 connections **per endpoint**, 1 to 64 (a value outside that range is replaced by the default and the gateway logs a warning at boot, see [Bad values replaced by defaults](#bad-values-replaced-by-defaults)). One connection is what the grpcbox client held. **Raising it has consequences:** calls go round-robin over the live connections, so behind a layer-4 VIP in front of several server replicas the connections can land on different replicas, which the reconcile tolerates only probabilistically (see "Several core replicas" under [What happens when the server restarts](#what-happens-when-the-server-restarts)), and after a certificate change the connections redial independently, and the gateway sums the server's per-connection stream limit over them while each connection enforces its own (see "Several connections per channel", #6057). Registration and inventory calls run one at a time, so a larger pool does not speed them up. Keep 1 |
| `connect_timeout` | 5000 | Milliseconds allowed for the TCP connect and, separately, for the TLS handshake, 1 to 600000 |
| `max_receive_message_bytes` | 16777216 (16 MiB) | The largest response message accepted, up to 1 GiB; a larger one fails the call as soon as the limit is passed |

The grpcbox-era options `balancer`, `encoding` and `sync_start` are accepted and ignored.
Messages are never compressed (a compressed response message fails the call).

**How calls use the channel.** The channel process only owns the connections: it opens
`pool_size` of them per endpoint when it starts, notices when one comes up or goes down, and
reopens a lost one after a delay of 100 ms doubling to 5 s, with up to 20% jitter added on
top (so the longest delay is about 5.8 s, and the delay returns to 100 ms only once a
connection has stayed up for 5 s), so a restarted server is not met by every gateway at the
same instant. A call does not pass
through that process: it takes the next **live** connection, round-robin, and sends its
request there. A call that finds no live connection waits, at most for its own timeout, for
one that is already connecting; if none is connecting it fails **at once** with the last
connection error (`econnrefused`, `closed`, a TLS alert name), so a dead server is answered
in microseconds and the circuit breaker sees it. The per-call timeout is 5000 ms and covers
the connection wait; the callers do not change it. Nothing recycles a connection that is up:
there is no connection-age cap.

**TCP_NODELAY** is on for every connection by default (`upstream_tcp_nodelay`, see the table
under *Upstream channel tuning*).

**Certificates.** The gateway reads no certificate file itself: `SslOptions` reach Erlang's
`ssl` application, which reads `certfile`, `keyfile` and `cacertfile` when a connection's TLS
handshake runs. A connection that is up keeps presenting the certificate it opened with; a
reconnect presents the files as they are then, except that `ssl` caches file contents and
cleans that cache about every 120 s. MEASURED with this channel on OTP 28 against a local TLS
listener that requires a client certificate: after the files were replaced, the open connection
kept presenting the old certificate; a reconnect inside the cache window presented the old
one again; a reconnect after the `ssl` cache was cleared presented the new one. Replacing
the files therefore takes effect on the next reconnect, which happens when the connection
drops (a server restart does it) and can still present the previous certificate for up to
about 2 minutes. With the default of one connection per endpoint this is all or nothing, as it was with grpcbox. If you raise `pool_size` above 1, each connection redials on its own when it drops, so after a certificate change (or while an expired certificate is still in use) some calls can be refused by the server's peer check while others succeed, until every connection has redialed (INFERRED from the channel code, not run); see [Gateway upstream peer authorization](server-admin.md#gateway-upstream-peer-authorization)
for the procedure around pins and expiry.

**Log volume while TLS keeps failing.** Every failed TLS handshake writes the channel's own
`down` line plus Erlang `ssl` progress reports, about 5.8 KB per attempt in a probe. A
connection that fails persistently (a wrong CA, an expired certificate) redials about every
5.8 s once the delay has reached its cap, which at `pool_size` 1 comes to roughly 100 MB a day
(DERIVED from that figure, not measured over a day); a larger pool multiplies it, and a probe
at `pool_size` 8 wrote 369 KB in 12 s. Bound container logs (`logging: {driver: json-file,
options: {max-size: "50m", max-file: "5"}}` in Compose) and alert on the failure rather than
reading the log. The `ssl` progress reports list the option sets of each TLS connection,
including the **file paths** of the key and certificate (never the key's passphrase, probed
on OTP 28.4.2); treat the gateway log as sensitive to the same degree as the paths are.

**What the gateway refuses at boot.** Before any listener is bound it exits, with a critical
log line, when:

- a `{grpcbox, [{client, _}]}` or `{grpcbox, [{servers, _}]}` entry exists, in the application
  environment or in any config file the VM was started with (nothing reads them; see the
  upgrade notes);
- `upstream_client` is present but unusable: the log line gives the shape of the first defect
  (`bad_client_config`, `bad_channel`, `bad_endpoint`, `bad_host`, `bad_socket_options`),
  never the value, because SSL options name key files;
- a channel lists more than 16 endpoints (`{too_many_endpoints, Name, Count, 16}` in the `<Why>` of
  the line below). The gateway keeps one circuit breaker per endpoint in a fixed-size cell and
  labels its metrics by endpoint, so the count is bounded; give the channel at most 16;
- no channel is named `default_channel`. A gateway with none would register no agent and
  forward no heartbeat while `/readyz` answered ready (its `upstream` check only tests that
  the `yuzu_gw_upstream` process is alive, not that the server is reachable). Only the literal
  `{yuzu_gw, [{allow_no_upstream, true}]}` excuses it, for a gateway under test;
- **any** `https` upstream endpoint lacks `{verify, verify_peer}`, or lacks a `cacertfile` /
  `cacerts` of its own (`Refusing to start: the upstream channel uses TLS (https) WITHOUT
  {verify,verify_peer} and a {cacertfile,...} of its own`). Without a CA of its own the TLS
  stack trusts the operating system's CA store, so any publicly trusted certificate for the
  server's name would be accepted. One verified endpoint does not excuse an unverified one:
  calls go round-robin over all of them. Only the dev/CI override
  `YUZU_GW_ALLOW_UNVERIFIED_UPSTREAM=1` excuses it (the gateway then logs a warning);
- a TLS file named by an `https` endpoint (`cacertfile`, `certfile`, `keyfile`) is a directory or
  another non-file (`Refusing to start: a TLS file of an upstream endpoint is a directory or not
  a regular file`; reason `unusable_upstream_tls_file`). It cannot become a file by waiting, and a
  container runtime creates exactly this in place of a bind-mounted file that does not exist on
  the host. A file that is merely **missing**, empty or without a certificate is not refused;
  see [A CA, certificate or key file that is wrong](#a-ca-certificate-or-key-file-that-is-wrong);
- one channel lists both `http` and `https` endpoints (`Refusing to start: the upstream
  channel <name> lists both plaintext (http) and TLS (https) endpoints`; reason
  `mixed_upstream_endpoints`). Calls go round-robin over every live connection, so some would
  travel unencrypted whatever the `https` endpoint is verified against. There is no override:
  give the channel one scheme.

The boot log then names the posture: `mutual-TLS` only when every endpoint also carries a
`certfile` and `keyfile`, otherwise `server-authenticated TLS (no client certificate)`. The
gateway does not require the client certificate; the server enforces it (mutual TLS plus
the gateway's SPKI pin, see [Gateway upstream peer
authorization](server-admin.md#gateway-upstream-peer-authorization)), so a gateway without one
boots and is then refused by the server.

**Keys that look related and do nothing.** `upstream_addr`, `upstream_port` and
`upstream_pool_size` are read by nothing: the endpoints of the channel are what is dialled,
and the pool size is the channel's `pool_size`. This was already so before the client was
replaced. The environment variables `YUZU_GW_UPSTREAM_ADDR` and `YUZU_GW_UPSTREAM_PORT` are
now **ignored with a boot warning** (`YUZU_GW_UPSTREAM_ADDR is set but has no effect`); they
no longer log an `ENV override` line as if they had applied. Change the endpoint in the channel
to repoint a gateway, not these variables.

**Two limits of the endpoint.** An IPv6 literal host (`"::1"`) fails name resolution in a
retry loop unless the endpoint's `socket_options` include `inet6`, and `"[::1]"` fails too;
the dial is IPv4 only, with no fallback, so `localhost` against an IPv6-only listener reads as
`econnrefused`. Both look like a server that is down. A `pool_size`,
`connect_timeout` or `max_receive_message_bytes` that is out of range or not an integer is
replaced by its default; see [Bad values replaced by defaults](#bad-values-replaced-by-defaults).

#### A CA, certificate or key file that is wrong

When the CA, certificate or key file an `https` endpoint names is missing, unreadable, empty
or holds no PEM certificate (or no PEM key, for `keyfile`), Erlang's `ssl` rejects the whole
option set. Every connection attempt then fails in about 2 ms with the one word
`bad_tls_options`, which says nothing about which file. The gateway therefore looks at the
files itself and says it in three places:

1. **At boot**, one WARNING per file: `Upstream channel default_channel endpoint
   gw.example:50055: cacertfile /etc/yuzu/ca.pem does not exist (yet). Every connection to it
   fails until this is fixed. The gateway starts anyway ...`. The gateway starts on purpose: the
   server generates its certificates on its first start, which can be after the gateway's, and
   the channel keeps retrying. A **directory** where a file belongs is the one case it refuses
   (see above).
2. **While it keeps failing**, an ERROR line from the channel, the first at once and then at
   most once a minute: `Upstream channel default_channel: the TLS client options cannot be used,
   so every connection fails: cacertfile /etc/yuzu/ca.pem does not exist (yet). The gateway
   keeps retrying and /readyz stays 503 until this is fixed`. If none of the files is at fault,
   it says so, and the cause is one of the other `ssl` options.
3. **In `/readyz`**: the check `upstream_tls_files` is `false` and the whole answer is 503
   `not_ready` while the most recent connection attempt of any channel failed because its TLS
   options are unusable. It is a table read, so a slow upstream cannot hold it. The circuit
   breaker alone would have stayed closed until five calls had failed.

The reasons are `does not exist (yet)`, `cannot be read (permission denied)`, `is a directory,
not a file`, `is not a regular file`, `is empty`, `contains no PEM certificate` and `contains no
PEM private key`; any other file error is shown as its POSIX name (`eio`). The path of a
`cacertfile` or `certfile` is printed, the path of a `keyfile` is **never** printed (the line
says `keyfile`, and you know which key your configuration names).

Limits, so the signal is not read as more than it is:

- It reports the **most recent attempt**. If the server is also down, the TCP connect fails
  before TLS is tried, the report clears, and it returns once the server is reachable. A gateway
  with both problems is not ready for the first reason either way.
- The file check reads each file once per failed attempt and parses it only up to 4 MiB. A file that is
  a valid PEM certificate but the wrong one (another CA) is not a file problem: it fails the
  handshake with a TLS alert such as `unknown_ca` instead, which the `down (<alert>)` lines
  and `yuzu_gw_upstream_tls_handshake_failures_total` carry.
- A key that does not match its certificate is not detected here.
- The OTP `ssl` progress reports that also appear on each attempt still print the option set,
  key file paths included (tracked separately); this line adds none.

#### Bad values replaced by defaults

A channel option that is present but is not an integer inside its range does not stop the
gateway. It is replaced by the option's default, and the gateway logs one warning per option at
boot, before it binds any listener:

```
Upstream channel default_channel: pool_size is 100, not an integer from 1 to 64; the default 1
is used instead (docs/user-manual/gateway.md 'Bad values replaced by defaults').
```

The gateway starts anyway on purpose: a typo in a tuning option would otherwise turn into a
refusal to boot on the next restart, on every gateway that shares the file. The cost is that the
gateway that runs is not the one the file describes, so look for this warning after any change to
`upstream_client`.

| Option | Accepted | Default used instead |
|---|---|---|
| `pool_size` | integer, 1 to 64 | 1 |
| `connect_timeout` (ms) | integer, 1 to 600000 | 5000 |
| `max_receive_message_bytes` | integer, 1 to 1073741824 | 16777216 (16 MiB) |

What the warning says about the value: an integer is printed as it is, an atom by name
(`infinity`), and anything else only by its type (`a list`, `a binary`, `a float`, `a map`). So
`"4"` (a string) and `2.0` (a float) are both replaced, and the warning reads `a list` and `a
float`. The contents are not printed, because these options sit beside the channel's SSL options
in the same file.

To clear the warning, correct the value in `sys.config`. It takes effect the next time the
gateway starts, and a restart disconnects every agent the node holds (see [What happens when the
server restarts](#what-happens-when-the-server-restarts)), so schedule it like any other restart.

What this warning does **not** cover:

- A value that is valid but unwise. A `max_receive_message_bytes` of a few hundred bytes is in
  range, so it is used as written, and every response larger than that then fails the call
  after the server has already acted on the request (a `ProxyRegister` is committed on the
  server and the gateway sees an error).
- An option that is misspelled or unknown, such as `poolsize`. It is not a bad value, it is
  simply not read, and nothing is logged.
- Other gateway settings. Each is described where it is introduced; this warning concerns the
  channel options above only. `upstream_tcp_nodelay` and the other boolean environment
  settings log a warning of their own when their value is invalid.

### Per-endpoint circuit breakers

A channel with more than one endpoint (a gateway that dials both replicas of a server pair)
keeps one circuit breaker **per endpoint**, so a hung replica opens its own breaker and the healthy
replica keeps serving. With **one** endpoint the endpoint's breaker is the gateway's breaker, with
the same states, thresholds, generations and log lines.
This is a part of the work tracked by #5648 and advances it. It does not by itself lift the HA
safe-to-scale gate, which also needs the recorded rig run described under "How it is checked".

**What counts as an endpoint.** The endpoints of the `default_channel` entry of `upstream_client`
(at most 16: a channel with more is refused at boot, `{too_many_endpoints, Name, Count, 16}`). An
endpoint is named in metrics and `/readyz` by its `host:port` as configured. A channel's pool
connections to one endpoint share its breaker.

**What is charged to which breaker.**

- A call is charged to the endpoint whose connection carried it, including when the call timed
  out or the connection was lost. The generations of every endpoint are read before the call; a
  result counts against endpoint E only while E's breaker is not open and its generation is
  still the one read, so a late timeout from before E last moved is dropped.
- A call that never reached a connection (every endpoint it may use has none up) is charged to
  the endpoints it was allowed to use, never to one it avoided. This is what makes a **dead**
  endpoint beside a **hung** one trip: the hung one opens, and the calls that then find nothing to
  use open the dead one.
- Answers that blame the request (INVALID_ARGUMENT, FAILED_PRECONDITION and the others the module
  doc lists), the re-registration refusal and a local encode failure are never charged.

**Routing.** A call asks the client to avoid every endpoint whose breaker is not closed. There is
no fallback to an avoided endpoint. An endpoint that is half open is probed by one call at a time
(a token per endpoint taken by compare-and-swap, held until the probe is decided or its deadline
passes), or, when no call can be its probe, by the gateway's own idle probe (see "Reading a hung
server"); every other call goes to a closed endpoint. While an endpoint is closed only an
idempotent call (the three under Failover) may be the probe, so a live registration is never spent
on a possibly hung endpoint; with no endpoint closed any call may. With no endpoint closed and no
probe token free, the call is refused with `circuit_open`.

**Failover.** Three calls are idempotent and are tried **once** more on another endpoint whose
breaker is **closed** (never a half-open one), inside the caller's deadline, when the first
attempt fails in a way that counts against a breaker: a re-presented `ProxyRegister`
(`reregister_session/3`, an owner restart), a replayed `ProxyRegister` and `ProxyInventory`. The
failed attempt is charged to its endpoint before the retry is made. A **live** `ProxyRegister` (it mints a session and can
spend a single-use enrollment token), `NotifyStreamStatus` (ordered pairs, with their own held
store and resend) are never retried; they still avoid
endpoints that are not closed, except that the **last gasp of a planned stop** (the final send of
held stream-status notices) avoids the same endpoints the heartbeat flush does, so a notice is not
sent to a hung server while a healthy one can carry it, and avoids none when no closed endpoint with
a connection exists: it is the only chance to send them, so it sends even when no endpoint is closed.
A `ForwardGuardianMessage` is not part of this failover. The gateway holds
it and sends it again later, as described under [Guardian forward hold](#guardian-forward-hold): it is
not dropped for an open breaker. A Guardian send goes to an endpoint whose breaker is closed and
its result is charged to that endpoint's breaker, so a dead or hung endpoint opens its own breaker
after the failure threshold and no Guardian send goes there after that (the sends already out when it
opened time out and are held again). A send is the probe of a half-open endpoint only when no endpoint
is closed (see [Guardian forward hold](#guardian-forward-hold)). A queued
registration replay that finds no endpoint it may use waits and asks again, within the replay
deadline, while any endpoint is not open (it is not consumed as failed); with every endpoint open
it fails at once. The heartbeat flush passes the same avoid list, but only while a closed endpoint
that has a connection exists (with none, it avoids nothing), and never takes a probe, because a flush that round-robins onto a hung endpoint stalls every other chunk by its
timeout and starves the healthy replica's lease renewals.

**The aggregate.** What the rest of the gateway reads as "the breaker" (`circuit_state/0`, the
proxy gate, the held-notification drain, the replay pump, the `cb_*` fields of
`sys:get_status(yuzu_gw_upstream)`) is the aggregate of the endpoint breakers: closed while any
endpoint is closed, half open while none is closed and any is half open, open when all are open.
It reads breakers only, not connections. Its generation moves whenever the aggregate **enters**
half open from any state, so a result read before that cannot be mistaken for one of the new half
open.

**`/readyz`.** With one endpoint the `circuit_breaker` check is the breaker. With
several, the gateway is ready while **at least one endpoint is usable**: its breaker is not open
and a connection of it is up. The body adds one object per endpoint, read without a call into the
upstream process:

```json
{"status":"ready","checks":{"circuit_breaker":true, ...},
 "upstream_endpoints":[{"endpoint":"s1:50051","state":"closed","connected":true,"usable":true},
                       {"endpoint":"s2:50051","state":"open","connected":true,"usable":false}]}
```

`connected` is `null` when the channel is not running.

**Metrics** (all labelled `endpoint`, at most 16 series each, every series created at 0 at start):

| Metric | Meaning |
|---|---|
| `yuzu_gw_upstream_circuit_transitions_total{endpoint,state}` | Transitions of one endpoint's breaker. Pre-seeded for every endpoint and state, so the first open is visible to `increase()`. |
| `yuzu_gw_upstream_endpoint_failures_total{endpoint}` | Failures charged to the endpoint's breaker. |
| `yuzu_gw_upstream_endpoint_state{endpoint}` | 0 closed, 1 open, 2 half open. |
| `yuzu_gw_upstream_endpoint_connection_up{endpoint}` | 1 while a connection of the endpoint is up (a dead endpoint reads closed on the state gauge until calls fail against it). Sampled every `telemetry_gauge_interval_ms`. |
| `yuzu_gw_upstream_usable_endpoints` | Endpoints usable now; 0 is what makes `/readyz` 503. |

**Alerts.** `YuzuGatewayUpstreamCircuitOpened` is per endpoint (warning): it names the endpoint
that cannot be reached, and with another endpoint usable it is a degraded pair, not an outage. Its
labels are `instance` and `endpoint`, and it fires once per open endpoint: routes, silences and
inhibit rules that match on its labels should match both.
`YuzuGatewayNoUsableUpstream` (critical) fires when no endpoint is both closed and connected for 3
minutes: `sum by (instance) ((yuzu_gw_upstream_endpoint_state == bool 0) * on (instance, endpoint)
yuzu_gw_upstream_endpoint_connection_up) == 0`.

*Usable, in `/readyz`, and in the alert, are two different things.* `/readyz` (and the
`yuzu_gw_upstream_usable_endpoints` gauge) counts an endpoint as usable when its breaker is not open
and, with several endpoints, a connection of it is up: a half-open endpoint counts, because it is
about to be probed. The alert asks for a **closed** and connected endpoint, because a hung pair
cycles open and half open (one RPC timeout) and would read usable for part of every cycle, resetting
the alert's hold for ever, and because, with `upstream_idle_probe` off, a half-open endpoint that no call probes stays half
open and would read usable for ever. So `/readyz` can answer ready while the alert fires, and the gauge is not the
alert signal.

With **one** endpoint `YuzuGatewayNoUsableUpstream` fires on the same outage as
`YuzuGatewayUpstreamCircuitOpened`. To page once, add an Alertmanager inhibit rule:

```yaml
inhibit_rules:
  - source_matchers: [alertname = "YuzuGatewayNoUsableUpstream"]
    target_matchers: [alertname = "YuzuGatewayUpstreamCircuitOpened"]
    equal: [instance]
```

**Reading a hung server.** A server that is up but not answering shows as
`yuzu_gw_upstream_rpc_errors_total{code="timeout"}` (a client timeout; the gRPC status 4 is a server answer) rising while that endpoint's
`yuzu_gw_upstream_endpoint_connection_up` is 1; after the threshold its
`yuzu_gw_upstream_endpoint_state` is 1 and the other endpoint's stays 0. A server that is gone
shows `connection_up` 0 and no calls charged to it until it is the only endpoint left to use.
Pausing a replica (`docker pause`) is a hang; stopping it is a dead endpoint.

A **dead** endpoint beside a healthy one is not a failure of any call: nothing is sent to an
endpoint with no connection, so its breaker stays closed (state 0) and no rpc error names it. Only
`yuzu_gw_upstream_endpoint_connection_up` 0 (and `connected: false` in the `/readyz` body) shows it,
and no alert fires for it while another endpoint serves; alert on `connection_up == 0` for
`for: 5m` yourself if you want to know (not shipped: a low-severity rule on every restart of a
replica would be noise). A **half-open** endpoint is probed by a call that reports its result (an idempotent call that can fail over, or a notification) and, whenever no probe of that endpoint is out, by an empty `BatchHeartbeat` the gateway sends to that endpoint alone (the server ingests nothing: it renews no lease, reads no session directory and writes no presence, but the server counts it as one `BatchHeartbeat` call). One probe is out at a time; a probe that reaches no server (a local refusal) reports nothing, and the gateway probes again once its hold has passed; a failed probe reopens the endpoint with the longer timeout and the next half-open cycle probes again, so a recovered replica closes on a quiet fleet without waiting for traffic. The probe proves that the server answers and passes its peer check, not that its database is healthy: a replica that answers it but fails real calls closes, then opens again after the failure threshold (`YuzuGatewayUpstreamCircuitOpened` flags that as flapping). A probe that fails is counted under `yuzu_gw_upstream_rpc_errors_total{rpc_name="batch_heartbeat"}`, the label the heartbeat flush uses, so on a gateway with a hung replica that series gains about one error per half-open cycle (10 to 30 s) on top of the flush's own. The heartbeat flush never takes a probe, and avoids an endpoint that is not closed only while a closed endpoint with a connection exists. `upstream_idle_probe` set to `false` turns the idle probe off.

**How it is checked.** The eunit module `yuzu_gw_upstream_endpoint_tests` runs two real listeners
behind a real channel and the real upstream process: one hung endpoint, one dead endpoint, dead
and hung together, a flood of concurrent timeouts, failover against no failover, single-flight
probes, the heartbeat flush, and a one-endpoint run against a model of a single breaker. The
`breaker` scenario of `scripts/ha/ha-gateway-two-replica-probe.sh` does the same on the `pair`
rig with a paused replica. Its run history (five attempts of three runs, 0, 0, 0, 3 and 3 passed, the last two under
changed pass conditions) is in `docs/ha-spikes/ws13-6-two-replica-probe.md`; the figures in this section come from the
unit tests and from that one 20-agent single-host rig, not from a production fleet.

**What the exposure is.** `/readyz` (`health_port`, 8081 by default) and `/metrics`
(`prometheus_port`, 9568) are unauthenticated and bind **all interfaces**; nothing in the gateway
restricts them. The `upstream_endpoints` field of the `/readyz` body and the `endpoint` metric label
therefore name the upstream server addresses (`host:port` as configured) to anyone who can reach
those ports; `/metrics` carries the label as well, so removing the field would not remove the
exposure. If the server's address is not for the gateway's neighbours,
restrict the two ports at the network (a firewall, a container network, or publishing them to the
monitoring and load-balancer networks only), as for any gateway observability port. Keep 8081
reachable by the load balancer's health check (the two-replica HAProxy configuration,
`deploy/docker/ha-gateway-failover/haproxy-two-replica.cfg`, checks port 8081) and 9568 reachable by
Prometheus: restricting both to loopback alone would break both.

**Not covered, known.**

- One endpoint that fronts several replicas (a layer-4 virtual IP, or a name with several
  addresses) is one endpoint and has ONE breaker and no failover: per-endpoint behaviour needs each replica listed as
  its own endpoint.
- During a shared-database brownout both replicas time out, each endpoint's breaker counts its
  own failures, and the idempotent calls are made twice until a breaker opens, so inventory load
  can double for that time.
- A call whose first attempt times out may still be executed by a server that is un-hung later
  (`grpc-timeout` is relative, so a frozen server starts a fresh clock when it resumes); whether
  the server stops such a call is not verified.
- The stream-permit sizing (#6057) assumes one connection's limit; with a pair a stream-limit
  refusal counts against nothing, but a lowered server limit or larger pools need re-sizing.
- Endpoints that mix `http` and `https` (the gateway refuses them at boot), and a name that
  resolves to several addresses behind one endpoint, are not exercised.
- Quiet-fleet recovery: the idle probe is an empty `BatchHeartbeat`; a server that answers that and fails real calls closes the breaker and opens it again on the next failures.
- A probe token is held for one RPC timeout plus a second. If the probe is still running when it
  expires a second probe can go to the same endpoint; the release of a token is a compare-and-swap,
  so a late result never frees a newer holder's token.
- A pool of more than one connection per endpoint (`pool_size` above 1) with connections coming and
  going: the waiting callers that avoid endpoints are tracked apart from the others and are not
  exercised under churn.
- After load moves to the healthy endpoint, its stream permits (#6057) are sized for one
  connection's limit; a `too_many_streams` refusal counts against no breaker, so it is invisible to
  the breaker but shows as `yuzu_gw_upstream_rpc_errors_total{code="too_many_streams"}`.
- Hot code upgrade (`code_change`) builds the endpoint breakers from the channel's current
  configuration: endpoint 1 keeps the breaker the process had, the others start closed. Hot code
  upgrade is not supported.
- That a `NotifyStreamStatus` is never retried on another endpoint rests on a source-text test and
  on reading the code, not on an end-to-end test (a requeued notification is sent again by the
  held-notification drain, which cannot be told apart from a retry by counting calls).
- A pick that waited for a connection with nothing avoided names the endpoint from the slot that
  holds the connection; if the connection was lost in that instant the call is attributed to
  endpoint 1. This is documented in the code only, with no test.
- A result that names no endpoint, and an exception out of the client, are charged to endpoint 1
  and to every endpoint the call was allowed to use respectively; a pick that waited for a
  connection with nothing avoided can name endpoint 1 for a connection that was lost in that
  instant (one call, one failure).

### Guardian forward hold

A Guardian drift event that an agent sends is forwarded by the gateway to the server with a
`ForwardGuardianMessage` call. The gateway **holds** every forward it admits in a bounded in-memory store, sends it with
a retry, and counts every event it gives up on, by reason, as **returned** (the agent can send it
again) or **lost** (it cannot). The hold lives in gateway memory only:
read "What can still be lost" below before you rely on it.

- **Returned and lost.** Each reason the gateway gives up on an event is on exactly one of two
  counters, `yuzu_gw_guardian_forward_returned_total{reason}` and
  `yuzu_gw_guardian_forward_lost_total{reason}`. **Returned** means the gateway has handed the
  report back to its agent: `ttl`, `attempts`, `poison` and `crashed` end an event the gateway had accepted,
  and `queue_full`, `bytes_full`, `agent_full` and `peer_full` refuse one at arrival. An agent build that keeps its
  own copy of its recent Guardian reports can send a returned report again; an agent build that does
  not (no released build does yet) cannot, and for such an agent a returned report is as gone as a
  lost one, so read `returned` as a loss until your agents keep that copy. **Lost** means sending the
  same report again cannot work: `rejected` (the server answered `INVALID_ARGUMENT`, its own statement that the report can never be stored, or the gateway cannot encode it; the server never answers `INVALID_ARGUMENT` on this call, so `rejected` can only be a request the gateway could not encode, see "Delivered means" below),
  `too_large` (over the 128 KiB cap), `unavailable` (the hold table does not exist: a defect), and
  `no_custody` / `no_custody_refused` (the agent answered a gateway signal with a failure, so it
  keeps no copy: what the gateway gives up for it from then on is gone; `no_custody` ends an
  accepted forward, `no_custody_refused` is a refusal at admission). The give-up that made the
  gateway signal that agent in the first place is counted `returned`, before the failure reply
  could be known.
  `poison` (after the eighth counted try, see "Limits on retrying") is returned, not lost: it is the
  gateway's own inference that the report is the problem, and the gateway does not end a report on
  its own inference, so the agent is owed and its copy comes back by replay. A report that really is
  bad can therefore come back on every replay, so it cycles (see "Pilot residuals" below).
  The two counters share no reason, and `lost` is the one that always means a report is gone.
  **`no_custody` is kept off a page on purpose.** While no released agent keeps a copy, every agent
  that answers a signal answers with a failure, so `no_custody` and `no_custody_refused` rise for
  every agent of the fleet that gives up a report. They are lost in the sense that nothing can bring
  the report back, and they stay out of the paging alerts only for that reason (owner decision, 2026-12-17: they are
  lost, not returned; commit `c26b58bd3d` made them so; the gateway reads no agent build's capability, only the answer).
  The exemption ends when your fleet's agents have been upgraded to a build with the copy (#11101), not
  when that release ships, because an agent not yet upgraded still answers with a failure: from then a
  `no_custody` increase means an agent that should keep a copy answered that it does not, and it is to be paged on. The agent
  half is in the development tree (#11101) and in no released build; its contract, including the `ack`
  command that releases its copy, is design document section 7.3.
- **Owed agents.** When the gateway gives up on a report with a `returned` reason it records that
  the agent is owed a replay: one small row per agent, in the supervisor's table beside the held
  reports (so a restart of the upstream process keeps it), counted by `yuzu_gw_guardian_owed_agents`
  and aged by `yuzu_gw_guardian_owed_oldest_age_seconds`. The row names the session and the peer
  address the report was held for (the session stamps both on the held report when it is admitted).
  The gateway does not ask whether the agent has a session at that moment: between an agent's
  session process dying and its replacement registering the registry has none, although the stream
  is alive and the agent will not send again by itself. A report of an older session of the agent
  that is given up after the agent reconnected leaves the row alone while the registry names a live
  session that is not that entry's (the replay asked of the live session sends every report the
  agent has had no ack for, that one included); this holds whether the give-up is the upstream
  process's (an entry it held) or the session's own refusal at admission, because a session that a newer one has
  superseded can still stream for a while and still refuses reports. A report of the session the registry names that is given up over
  an OLDER session's row takes the row for its own session (a swap of exactly the row that was read,
  read again up to three times if the row changed meanwhile), so the older session's late hold
  cannot delete it with nothing owed. When the registry names NO session (the owner is restarting, or
  the registry itself is down) it cannot say which of the two sessions is the older, so the row,
  whichever session it names, is kept owed for whichever session returns: it takes no session (one
  more report is counted on it, as for any give-up) and no signal for either session deletes it. A
  row that is `no_custody` (an older session proved the agent keeps no copy) cannot be taken that way,
  because its proof belongs to that older session and says nothing of the other one: the other
  session's report is owed as a fresh row with no session (a new hold id, not yet acknowledged, none of
  the old row's evidence), swapped in for exactly the `no_custody` row that was read, so the report is
  counted returned with a replay owed and not returned with nothing owed. A signal or a session that
  finds a row naming another session takes the row over (it becomes that session's, its hold
  acknowledgement cleared, and it is sent a hold), only while the registry names that session: a
  session that a newer one superseded before it registered, reached streaming or handled the signal
  leaves the row, and so does one that finds the registry naming nobody (the row may be the live
  session's). A report that cannot be sent again
  (`lost`) marks nobody. The row also holds the backoff for asking the agent to replay: an agent
  marked owed again within 20 minutes of its last replay waits `min(10 minutes, 30 s * 2^rounds)`
  more. A report of that agent that gets through does not reset the rounds: the backoff only
  climbs, and the rounds are forgotten only when a `settled` row is swept (a partial admission,
  in which a report of the agent got through each round, otherwise kept the backoff at its first
  step). A row of an agent whose last
  replay was confirmed complete (state `settled`) is kept as that backoff memory and deleted 30 minutes
  after the replay; a row of an agent with a live session is never deleted for being old or for
  silence. **A row outlives the
  agent's session** (owner ruling, 2026-12-31): an agent that has had no `ack` since it started
  resends nothing by itself after a reconnect, so the row is what still asks. When a session ends,
  an `owed` row stays, and a row with a replay out goes back to `owed` (its counted tail is free,
  and it is not asked again until the 30 s replay floor since that ask has passed); when the agent
  registers again, the row becomes the new session's, is sent a hold and is asked to replay as usual.
  An agent that resends by itself takes the replay in place of its own resend if the replay arrives
  before that resend starts (its delay is 0 to 30 s). A `settled` row and a `no_custody` row (the
  proof was that build's) owe nothing and are deleted, uncounted, at the next registration; a
  `no_custody` row is also deleted when the session it names ends (a session with no id cannot be
  named, and its row is left to the absence rule below). Another session's give-up over that row while
  the registry names nobody replaces it with an `owed` row that names no session (above). A row whose agent
  has had no session on this node for 10 minutes, unbroken (2 minutes for a `no_custody` row; the
  10 minutes outlast the agent's longest reconnect wait of 5 minutes), is deleted by the signal tick and
  counted in `yuzu_gw_guardian_owed_dropped_total{reason="absent"}`, whatever its state: owed,
  with a replay out (after its replay timed out), acknowledged, or `no_custody`. The tick checks
  every owed row and every `no_custody` row each second (not only those due), and the clock starts at the first
  tick that finds the agent without a session and restarts if a session reappears or the registry
  cannot answer. Rows of absent agents take neither the hold window (500 a tick) nor the replay window (200 a
  tick), so a crowd of departed agents cannot hold up a live one. A session that ended abnormally,
  without removing its own row, is covered by the same reaper. So
  `yuzu_gw_guardian_owed_agents` counts the agents that are owed or have a replay out: it rises when
  an agent becomes owed and falls when the agent confirms its replay complete, is
  absent for ten minutes, or answers a signal with a failure that says it keeps no copy; a value that stays high means agents
  are owed and the gateway cannot ask them or they do not answer (see "The hold and replay signals"
  below, and `yuzu_gw_guardian_owed_unanswered_agents`).
- **Acknowledging settled reports (`ack`).** An agent that keeps a copy of a Guardian report and
  wants to be told when it may drop it sets `output` to `ack1` on that report's frame. When the
  server answers `acknowledged = true` for such a report, the gateway sends the agent the
  `__guard__` command `ack`, whose payload is the refs of the reports concerned: each ref is the
  first 16 bytes of the SHA-256 of the report's `payload` bytes, concatenated, at most 256 refs
  (4 KiB) a command. **`ack` means the report is settled, not that it was stored or applied**:
  `acknowledged = true` also covers a report the server refuses for good. The agent sends no reply
  to an `ack` and ignores a ref it does not know. Nothing else is acknowledged: a frame without
  `ack1` (so every agent that does not ask), `acknowledged = false` or no answer, a returned or
  lost report (`rejected` and `too_large` included). No released agent asks for an `ack` yet, so
  until one does this is inactive. Refs are sent on the once-a-second Guardian tick, or at once when
  one agent reaches 256, to the agent's current session on this node. They are held in memory only
  and never persisted: at most 16384 wait on a node, and a ref past that cap, for an agent with no
  session or with a session that has no stream, is dropped
  (`yuzu_gw_guardian_acks_dropped_total{reason}`); the stream can also drop the command under
  backpressure (`yuzu_gw_commands_dropped_backpressure_total`), and a gateway restart discards the
  waiting refs. A lost `ack` loses no report, because the server has already settled it: the agent keeps its copy
  until a later `ack`, its size cap, its resend cap or an age of 7 days releases it, and sends it
  again only under the conditions of design document section 7.3 (on a replay; after a reconnect or
  15 minutes only if acks have arrived; perhaps never). **Upgrade order: the server and the gateway before agents that ask for
  an `ack`.** A server built before the Guardian hold's server contract answered
  `acknowledged = true` on a store failure, so behind it an `ack` would release a report that was
  never stored.
- **The hold and replay signals.** The hold is a short shock absorber: it keeps a report for at most
  10 minutes and refuses new ones when full. What brings back a report it had to give up on is the
  agent's own copy: an agent build that keeps its recent Guardian reports (no released build does
  yet; it is a later agent release) sends them again when the gateway asks. The gateway asks with two
  fixed commands sent to its own connected agent, as the `__guard__` plugin's `hold` and `replay`
  actions, with no parameters. The only other command the gateway sends of its own is the `ack` (previous
  item). Nothing an upstream server or a request parameter says can choose what `hold` and `replay` say
  or whom they go to. For `ack` the server's answer decides only which of that agent's own report refs
  are named: a ref is sent when the server answers `acknowledged = true` for that report.
  - `hold` goes to an agent at once when its row is made or comes back to owed: the call that
    marks the row sends it. It is sent again every 60 s while the agent has not answered `held`, with no
    limit on how often, and again when a session of the agent starts streaming with its row unanswered.
    It tells the agent to keep its copy for now, and is repeated because the gateway drops a command
    under stream backpressure (`yuzu_gw_commands_dropped_backpressure_total`) and so one send is not enough.
    The same drop bears on the order of the two signals: see "the replay is written after the row's own
    hold" below, which is an order at the session's stream process, not a delivery to the agent. Every send carries a new command id, and
    the row names the current one: only the agent's answer `held` to that id ends the repeats. An
    answer to an older id, any other word, or a failure that does not say the agent keeps no copy is
    counted in `yuzu_gw_guardian_signal_replies_dropped_total` and changes nothing. An agent build that
    stays silent is sent the hold every 60 s for as long as its row lasts (at most 500 holds a tick).
    **After `held`, no further hold goes until a replay is asked.** A report the gateway gives up on
    later only raises the row's count of reports owed; no signal is sent for it until a replay is
    asked (asking a replay clears the acknowledgement, and from then holds are sent again every 60 s
    while the row is owed, until the agent answers `held` again), and while the
    replay gate is shut (the server cannot be reached, which is when reports are given up) none is sent
    for as long as it stays shut. In a test with the gate shut, no signal was sent in 300 s; that is the
    length of the test, not a limit. What keeps the later reports in the agent's copy is that the
    agent keeps one until an ack, its size cap, its resend cap or an age of 7 days removes it
    (design document section 7.3, "What `held` covers"). No released agent keeps a copy yet: until one
    does, treat a long outage as a risk of losing the reports given up late in it, not as covered.
  - `replay` goes to an owed agent only while the gateway is able to take what comes back: the
    upstream client is running, the circuit breaker is closed (or half open with a Guardian report
    delivered in the last 30 s), a call to the server succeeded in the last 30 s (an answered
    heartbeat flush counts), and no failure is shared by the node. One agent's failing report does
    not shut the gate: a failing head shuts it only when no other agent's report was delivered after
    that head's first failure and more than one agent has a failing head. When that is the only
    thing shut, one replay goes as a probe, and no other within 30 s of it; its delivery shows the
    failures are the agents' own and opens the gate. It is also paced: at most 200 new agents a tick, oldest first, and an agent whose backoff (above) has
    not passed is held, not replayed. The replay carries a new command id, which the row names. A
    full tail (384 reports, 768 KiB) is counted against the bounds for every agent whose replay is
    out; the count is of those rows, so it survives a restart of the upstream process and ends only
    with the round. The count decides only whether another replay may go: admission does not set
    that room aside, so reports that arrive meanwhile, the agent's own or other agents', can use it,
    and a replayed report then refused (`agent_full`, `peer_full`, `queue_full` or `bytes_full`) is returned and the agent
    is owed again. An agent build that keeps a copy and has received an `ack` since it started also resends it unasked after a reconnect; those
    reports bypass this replay admission, so the hold's refusal counters (`agent_full`, `peer_full`,
    `queue_full`, `bytes_full`) can rise without a report being lost: the refused one may already be
    stored, and the agent keeps its copy until an `ack`, its size cap, its resend cap or its 7 day age releases it. A replay goes only while the held reports plus the counted tails (and
    one more tail) stay under half of the entry cap and half of the byte budget
    (`yuzu_gw_guardian_replay_reserved` counts the agents whose replay is out), and while the agent's own held
    reports and bytes plus a tail fit in its own per-agent bounds: an agent whose own frames are still
    draining waits a tick. At the 8 MiB minimum budget that leaves room for about 5 agents replaying
    at once; the default 256 MiB leaves room for about 170 (the byte half is the tighter bound). The
    per-agent entry cap (`guardian_hold_max_per_agent`) cannot be set below 384, so a tail always
    fits an empty agent.
  - **Answered and not answered.** A replay is answered by the agent's own reply to it, `done`, with
    the replay's command id (the agent writes it after its resent reports); a report of the agent that
    arrives is not an answer. The agent's contract for these answers (the three words, and never a
    failure for a passing fault) is stated once in the Guardian design document, section 7.3. If no report of that agent was given up again while the round was out,
    `done` settles the row (`settled`: out of the owed gauges, kept 30 minutes as the backoff memory).
    If one was, the row is owed again, with a longer backoff, and the agent is sent a hold at once
    (`yuzu_gw_guardian_replay_answered_total`, answers `done` and `unclean`). A reply `busy` means the
    agent resent less than 30 s ago and sent nothing: the row is owed again, not asked for 30 s. A
    replay with no reply in 60 s, extended while the agent is still sending reports (180 s at most),
    is timed out: the row goes back to owed with one more unanswered round, the agent is sent a hold,
    and it is asked again after `min(5 minutes, 30 s * 2^unanswered)`. This is counted in
    `yuzu_gw_guardian_signal_unanswered_total`. A row of a live session is never deleted for silence:
    no answer says nothing about whether the agent keeps a copy. (An agent that never answers is
    therefore asked again, at intervals that grow to 5 minutes, until the row is removed; an agent that keeps
    no copy does not do this, because it answers, with a failure.)
  - **Agents that keep no copy.** An agent that does not know the actions (every agent today)
    answers with a failure ("unknown __guard__ action"). A reply to a signal is recognised by its command id (it starts `gwg-`, which
    the gateway mints only for its own commands, and a Guardian event carries no command id); it is
    never forwarded to the server and never logged as an orphan. A failure means the agent keeps no
    copy for the gateway to ask for only when ALL of these hold: it names the CURRENT hold or replay
    id of the agent's row, it comes from the session the row belongs to, and its text begins with
    `unknown __guard__ action` or `guardian engine not initialised` (a prefix match). Then the row
    becomes `no_custody` for the rest of that session (a row that named no session is bound to the session that gave
    the answer in the same write, so the end of that session deletes it and another session's give-up is not read as
    its own), the agent is sent no further hold or replay, one
    rate-limited line is logged and `yuzu_gw_guardian_no_custody_total` and
    `yuzu_gw_guardian_no_custody_agents` count it. Any other failure changes nothing and the agent keeps
    being asked: a failure whose text is not one of the two (a transient one such as the agent's own
    `guardian dispatch threw (firewalled)`) is counted in `yuzu_gw_guardian_signal_replies_dropped_total`
    and logged, rate limited; a failure that has one of the two texts but names an id the row has
    replaced, or comes from another session, is counted there and not logged. A success with another
    word and an answer to a signal the row has since replaced are counted there too. A report such an agent has
    given up on stays given up: the row is not owed.
  - **A signal not sent.** A signal goes through the agent's session process. If the agent has no
    session here, nothing is sent (`..._signal_not_sent_total`, reason `no_session`) and its row is
    kept: the session may be restarting, and the row is deleted only after 10 minutes without one
    (above). A signal names the session its row belongs to; a session that is a different one
    writes nothing of that signal; if the row still names the signal's session and the registry
    names the session that handled the signal, that session takes the row over and is sent a `hold`
    (otherwise the row stays as it is: it may be the live session's). If the session exists but is not streaming yet, the session process drops the signal
    (reason `not_streaming`): a `hold` is then sent again after 60 s, and a `replay` returns its row to
    owed, not to be asked for 5 s. (A session whose owner process is restarting counts the signal as
    `not_streaming` too, and the held reports and the row survive the restart; a replay it never
    received times out as above.) A signal is written only while its row still wants it: a `hold`
    while the row is `owed` and names that hold, a `replay` while the row is `asked` and names that
    ask. A signal is counted `stale` and dropped when its row no longer wants exactly it: a hold for a
    row that is no longer `owed` or that names another hold id, a hold this session has already written, a
    replay for a row that is no longer `asked` or that names another ask id, or a row that is gone or in a state
    that wants no signal. A hold that reaches the session after the replay has been asked is one of these
    (reason `stale`), and the replay is written after the row's own hold. That order holds at the
    session's stream process: the hold is handed to the stream before the replay is. It is not a promise
    about the agent. The stream applies the backpressure check above to each command on its own, so it
    can drop the hold (counted in `yuzu_gw_commands_dropped_backpressure_total`) and still write the
    replay that follows it. The agent then runs that replay round without having seen the hold; a
    hold is sent again only when the round ends or times out and the row is `owed` and unacknowledged again.
- **Held, not dropped.** A forward waits while the Guardian lane has no free slot, while the
  breaker does not allow it, and while its own agent has a forward in flight. The gate allows a send
  when the breaker is closed or half open, and never while it is open. With several upstream
  endpoints a send goes to an endpoint whose breaker is closed, never to one that is open or half
  open, and its result counts against that endpoint's breaker, but only for what says the endpoint is
  unhealthy: no connection, a lost connection, and a timeout of the event's first send. An answered
  error status of any kind (`INTERNAL`, `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, a request fault), an
  `acknowledged=false` answer, a stream-limit refusal and a timeout of an event that was sent and
  failed before do not count, so one agent's frame cannot open the breaker the whole gateway shares
  (a stream-status notification does count those statuses; a Guardian forward is the one lane whose
  content an agent chooses). A dead endpoint times out many events once each, so one dead endpoint
  of several opens its own breaker and the sends then go to the others.
- **Half open.** While the breaker is half open, one Guardian send is in flight at a time (a send
  beside the probe could make it time out and reopen the breaker with a longer wait). With ONE
  endpoint the send passes as every call does and decides nothing: a delivered forward does not close
  the breaker and a failed one does not reopen it (a notification or a proxied call is the probe). With
  SEVERAL endpoints, none of them closed, the send IS the probe of one half-open endpoint (one probe
  per endpoint at a time, by the endpoint's probe token): a send that is answered closes that
  endpoint and one that fails reopens it, so the hold drains on a quiet fleet even when
  `upstream_idle_probe` is `false`. Once an endpoint is closed the window is whole again.
- **Order.** The events of one agent are sent first in, first out, one at a time, and are never
  merged or rewritten. Agents with something ready are served in turn, so one busy agent does not
  starve the others.
- **Retry.** A call that fails, times out, is refused for a stream limit, or is answered with an
  `acknowledged` field of `false` is retried after a delay per agent that starts at 500 ms and doubles
  to 15 s, each delay multiplied by a random factor between 0.5 and 1.0. An answer of
  `INVALID_ARGUMENT` (the server saying the report can never be stored), and a request the gateway
  cannot encode, are not retried: they end as `lost{reason="rejected"}`. No other status ends a report
  at once: `NOT_FOUND`, `ALREADY_EXISTS`, `FAILED_PRECONDITION` and `OUT_OF_RANGE` are never to be
  answered on this call, so one that arrives is a server mistake and is retried like any answered
  error, so the report is returned and not lost. An answer that omits `acknowledged` reads as `false` and is retried; a
  server that stores a forward must answer `acknowledged=true`.
- **Mass rejection is not defended at the gateway yet.** An `INVALID_ARGUMENT` answer is the server
  saying one report can never be stored, and the gateway ends that report as
  `lost{reason="rejected"}`, counted, with a rate-limited WARN (`Failed to forward guardian message
  for <agent>: ...`). It keeps no memory of such answers and does not read a run of them as a fault
  of the server, so a server that answered `INVALID_ARGUMENT` for valid reports would retire them
  one at a time. Nothing triggers that: the server answers `acknowledged` (true, or false for a
  store fault) on this call and never `INVALID_ARGUMENT`. It is not to send the status until a
  mass-rejection rule has shipped and a rig run has shown that a server that rejects everything
  for an hour and is then fixed loses nothing (design doc 7.4, "The PR 3 gate", which was skipped
  (2026-12-27) because the server never sends the status; a lexical test enforces that).
  A rise of `rejected` is a request the gateway could not encode: look at the
  `Upstream RPC <Method> raised` row of the log table (`code="encode"`). A restart of the gateway
  does not help and discards every held report and owed row (see "What can still be lost").
- **Limits on retrying.** Only the 10 minute TTL limits a retry after a failure that says nothing
  about the event (a refused or lost connection, a stream limit). After 8 tries that ended in a
  timeout, an `acknowledged=false` answer, or an error status other than `INVALID_ARGUMENT`, `UNAVAILABLE` and
  `RESOURCE_EXHAUSTED` (for example `INTERNAL`; those two, like a refused or lost connection, count nothing and
  are held to the TTL), the event ends instead of holding its agent's queue until the TTL, in a minute or two at the
  default timeout, and which counter it lands on depends on the evidence. If every counted try after
  the first had another agent's Guardian forward delivered after this event's first failed try, the
  report itself looks like the problem and it ends as `returned{reason="poison"}`: the agent is
  owed, like `attempts`, and the label is only for diagnosis (the gateway never ends a report on its
  own inference). If any counted try after the first had no such delivery (it was counted only because no other agent
  had a failing event, as on a quiet gateway with heartbeats alone), nothing proves the report is bad
  and it ends as `returned{reason="attempts"}`: the agent is owed. The first counted try is not
  classified (the anchor is its own first failure, so nothing can be after it yet). A try
  counts only when it points at the event and not at the server: some upstream call must have
  succeeded in the last 30 seconds (a heartbeat, a notify, a registration or any forward, not only a
  Guardian one), AND either another agent's Guardian forward was delivered after this event's first
  failed try, or no other agent has a failing event at the head of its queue. So one poison frame on a
  quiet gateway ends as `attempts` while heartbeats succeed, but when the Guardian path fails for every
  agent at once (for example the server's Guardian store is broken while heartbeats still succeed),
  nothing is delivered and several agents fail together, the tries do not count and each event ends by
  the TTL, not as a mass of `attempts` give-ups. With nothing succeeding (an outage) the limit does not
  apply and only the TTL does. The first failure of each event is the anchor, not "the last 30
  seconds": a broken store fails eight tries in much less than 30 seconds. A failure that is not yet
  shared (the first agent to fail, before any other has failed) is counted, so a store that fails for
  every agent can still charge a few tries before the others fail too. The state is in memory only. A send worker that dies without a result is retried once, then the event
  ends as `returned{reason="crashed"}`; an upstream restart with the send in flight counts toward the
  same limit of two. A send gets the `upstream_rpc_timeout_ms` the other calls get; a worker still
  out two seconds after that is killed by the gateway and the event is held again as a timeout. A
  worker never outlives the upstream process, so a restart does not leave a send running beside the
  recovered one.
- **Drain window.** The number of forwards in flight starts at `guardian_forward_max_inflight`
  (50), is halved when the server answers a forward as unacknowledged or a forward times out, and grows by
  one for each delivered result, up to that limit. This keeps a retry burst from holding the
  server's connection pool saturated when several gateways drain at once. One exception: a timeout
  of a send to ONE endpoint, while another endpoint's breaker is closed and has no failure, does not
  halve it. That endpoint's own breaker deals with it, and cutting the window of the whole node for
  one dead endpoint would leave the healthy ones nearly idle. The window starts at the configured
  limit (the `yuzu_gw_guardian_forward_window` gauge is that value from the first scrape).
- **A restart of the upstream process loses nothing.** The held events live in a table owned by the
  gateway's supervisor, not in the upstream process. When that process is restarted it rebuilds its
  queues from the table, indexes every held event again (those that were in flight get their attempt
  count raised by one) and counts each in `yuzu_gw_guardian_forward_recovered_total`. A frame that crashes the process
  on every attempt ends as `returned{reason="crashed"}` after its attempt limit, not as a crash loop.
- **Full store.** An event that does not fit is refused and counted returned (`queue_full`,
  `bytes_full`, `agent_full` or `peer_full`) at the moment of arrival. A held event is never evicted to make room.
  `agent_full` means this agent holds as many events as `guardian_hold_max_per_agent` or as many
  bytes as its share of `guardian_hold_max_bytes` (1/16 of it, and never less than 1 MiB, which is eight
  frames of the largest size), so no agent can take more than 1/16 of a budget of 16 MiB or more
  from the others, and at the 8 MiB minimum no more than 1/8.
  The share binds only large frames: an agent's 512 events of ordinary size (a few hundred bytes to a
  few KiB) are far under 1 MiB. Sixteen agents that each hold large reports can still fill a byte
  budget between them; then new events are refused as `bytes_full` until some are delivered.
  The limits are kept as counters beside the held events, and admitting and deleting events take no
  lock: they run side by side, and when many admissions arrive together a refusal can come marginally
  early (an admission that is itself about to be refused briefly counts). A session that is killed in
  the middle of admitting or deleting an event, or that raises an error there, is found by the
  gateway's own once-a-second check and at its start: the check sets every counter from the held events, so the counters never stay above
  the events actually held and an agent with nothing held is not refused as `agent_full` for long.
  The session counts the event accepted and wakes the upstream process before its admission ends (inside
  the same span the check watches), so a session killed after its event was added to the hold but before
  the wake-up leaves a held event the upstream process has not queued, and the same check finds it. When
  that check repairs anything, the upstream process queues every held event it does not already have
  that was admitted before the repair began (the repair reads the highest sequence number allocated
  while it holds the gate with no admission running, and the scan stops there; a later admission is
  queued by its own wake-up, after its own accepted count) and refreshes, for each event it queues,
  the time its agent's replay was last seen sending, from the event's admission time, as a wake-up does
  (counted in `yuzu_gw_guardian_forward_recovered_total`, which therefore also rises after a repair
  with no restart, with the WARN line `Indexed N held guardian
  forward(s) the queue did not have, after a repair of the hold's counters`), within the tick that
  repairs, and it is sent when the usual rules for sending allow (the breaker, the in-flight limit). It joins
  the tail of its agent's queue, so it can be sent after events of the same agent that were admitted later.
  An event already queued, or whose wake-up is still on its way, is not queued twice. The scan that finds
  the unqueued events runs in the upstream process after the repair's own recount; at 250,000
  held events it took 76 to 109 ms and about 58 MB of transient heap in a benchmark (not on a
  fleet). A session that finished admitting just before the repair, whose wake-up the upstream process
  has not yet handled, can have its event counted as recovered although nothing was lost. The
  event was counted accepted only if the session got that far: if it was killed before counting, the event
  is delivered or given up and counted when it ends but was never counted accepted, so the balance below
  reads above `accepted` by one for each such kill.
  Admitting and deleting never wait in normal operation, and a check that finds nothing to repair
  takes no gate. After such a kill or error the repair makes new admissions and deletes wait while
  it runs (164 to 252 ms at 250,000 held events, measured; at most 100 ms more if a live admission has not ended, in
  which case the check tries again a second later).
- **Reports from agents that keep a copy.** A frame marked `ack1` (#11101) is admitted only while
  the hold stays within **half** of the node's entry cap and byte budget, and within half of its
  source address's share; held reports of both kinds count towards those totals. So the resends of
  agents that keep a copy cannot use the other half, which stays open to reports that cannot be sent
  again. The per-agent bounds are not halved. A marked frame over a half is refused like any other
  (`queue_full`, `bytes_full` or `peer_full`): counted returned, the agent is owed and asked to
  send it again. A replay is admitted under the same halves and is asked only while its tail fits
  them: at every size an address has room for half as many marked tails as its share holds (**one** at
  the smallest caps), and an agent behind it that does not fit stays owed and is asked later.
- **Per-address share.** One source address may hold at most `guardian_hold_peer_divisor` (default
  4) parts of the hold: 1/4 of the byte budget and of the entry cap, and never less than two replay
  tails (768 entries, 1.5 MiB); replays, being marked, have half of it, so at that floor one address has one replay at a time. The address is
  the one the gateway already attributes to the agent's session (see "Client addresses behind a
  proxy"), never a value in a frame. IPv4 is used as it is, IPv6 is cut to its /64 and an IPv4-mapped
  IPv6 address counts as the IPv4 host. So every agent in one IPv6 /64 (one subnet) shares one
  address's quarter, and the IPv6 loopback and every other address that begins with the same four
  groups share a bucket as well. An agent whose address is unknown (no usable address from a
  trusted proxy, or text that is not an address) is not counted against any address, because a
  share for "unknown" would put every agent behind one proxy into one bucket. A frame over the share
  is refused as `peer_full`, counted returned and the agent is owed a replay; nothing held is
  evicted. A report from an agent that keeps a copy (its frame is marked `ack1`, #11101) has half
  this share and half the node's caps (see "Reports from agents that keep a copy"). The order of the
  bounds is agent, address, node. A replay also needs room for its tail in
  half of the address's share, counting the held frames and the tails of the replays already out for that address. The cost:
  an office of agents behind one NAT address shares one quarter of the hold, so in an outage it
  reaches `peer_full` sooner and recovers about half as fast as a fleet with its own addresses; the
  same holds for every agent when a layer 4 balancer hides the real addresses (a listener in
  `transport` mode behind it). Configure the listener's origin so real addresses are seen, or set
  the divisor to 1 and accept that one address can then take the whole hold. The key is read at
  start, so the change needs a gateway restart, which discards the hold and every owed row and
  disconnects every agent of the node: do it only if its agents can take the disconnect (agents
  without the #5183 fix stay wedged after a gateway restart). A rise of `returned{reason="peer_full"}` with nearly all sessions at
  one address is the sign, and that setting is the off switch for it. This bounds a
  hostile peer, it does not stop one that controls many addresses and many enrolled devices.
- **Frame size cap.** The whole report is capped at 128 KiB. A frame is refused at the moment of
  arrival, counted lost with reason `too_large`, and never held or accepted (retrying it would only be
  refused again), when its `payload` (the serialized Guardian event) is over 128 KiB (131,072 bytes) or
  when the encoded frame as a whole, every field included (`output` and `error` too), is over 128 KiB
  plus 4 KiB (135,168 bytes). The 4 KiB is room for the wrapper around the payload: the agent sets only
  `plugin`, `action`, `status`, `payload` and, on a report it keeps a copy of, `output` = `ack1`, and
  that wrapper measured 168 bytes around an empty payload without `ack1` and 172 with it
  (`erlang:external_size` of the decoded frame), so a frame at the payload cap is never refused
  for its wrapper. A typical event is well under 1 KiB; the largest one the agent builds from fields it bounds is about
  66.5 KB, and the registry value and the detail text it does not bound make up the rest of the
  allowance. A `too_large` refusal logs a warning (at most one a second, with the number held back),
  and is a defect in an agent build or a hostile peer, not a full hold. A frame under the cap counts
  against the byte bounds at its whole encoded size.
- **The hold is a short shock absorber, not storage for an outage.** It holds a report for at most 10
  minutes and only in the gateway's memory, in order to ride out a busy slot, a failed call or a
  server that is down for a few minutes. A server outage longer than the TTL, or a gateway restart,
  discards the reports it was holding.
- **The newest report is the one refused.** When a cap is hit the gateway refuses the NEW event and
  keeps the older ones it already holds; a refusal never evicts. So after a long outage the server
  can receive an old held verdict (up to the TTL old) while a newer one from the same agent was
  refused, and it can show that superseded verdict until the agent reports again. The refusal is
  counted in `returned_total`, so a rise in `queue_full`, `bytes_full`, `agent_full` or `peer_full` is the sign
  that the server's view of some agents may be stale.
- **Byte budget on a small container.** When `guardian_hold_max_bytes` is not set and the gateway can
  read a memory limit (the same one the memory shedder uses: the smaller of host memory and the cgroup
  limit), the default is the smaller of 256 MiB and 0.15 of that limit, and the gateway logs one info
  line with both numbers when it clamps. The default is never below 8 MiB: when 0.15 of the limit is
  below that (a limit under about 53 MiB), the budget is 8 MiB and the gateway logs a warning that
  the hold can then be more than 0.15 of the memory (boot is never refused). A value you set yourself
  is never clamped, and a value of 8 MiB or more is used as given, and a value below 8 MiB is raised to 8 MiB, with a warning.

Optional application environment keys of `yuzu_gw`, with the valid range of each. Set them in the
`yuzu_gw` section of `sys.config` (there is no environment variable and no shipped `sys.config`
entry; the defaults apply when a key is not set). **All six are read once, when the gateway
starts, so a change needs a gateway restart** (which discards the hold, see below). A value outside
its range is logged and replaced by the default, except the two that have a floor: a smaller positive
value is raised to the floor, with a warning (`guardian_hold_max_bytes` to 8 MiB,
`guardian_hold_max_per_agent` to 384):

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `guardian_hold_max` | 250,000 | 1,000 to 1,000,000 | Held events for the whole node |
| `guardian_hold_max_bytes` | 256 MiB, or 0.15 of the gateway's memory limit when that is smaller, never below 8 MiB (see "Byte budget on a small container") | 8 MiB to 1 GiB (a lower value is raised to 8 MiB, with a warning) | Bytes held for the whole node, counted as the encoded size of each stored frame (every field the agent sent, not the payload alone). This is not resident memory: see "Memory". One agent may hold at most 1/16 of it (never less than 1 MiB), whatever its entry count: an agent past that share is refused as `agent_full` |
| `guardian_hold_max_per_agent` | 512 | 384 to 10,000 (a lower value is raised to 384, with a warning) | Held events for one agent (an agent also has the byte share described above; either bound refuses as `agent_full`) |
| `guardian_hold_ttl_ms` | 600,000 (10 minutes) | 10,000 to 600,000 | How long an event may stay held before it ends as `returned{reason="ttl"}` (`lost{reason="no_custody"}` for an agent that keeps no copy) |
| `guardian_hold_peer_divisor` | 4 | 1 to 16 | The share of the hold one source address may take: 1/this of the byte budget and of the entry cap, never less than two replay tails (768 entries, 1.5 MiB). `1` turns the bound off. A frame over the share is refused as `peer_full`. See "Per-address share" below. Read once at start |
| `guardian_forward_max_inflight` | 50 | 1 to 50 | Forwards in flight; it can only lower the limit, so the 61 streams set aside for the lanes that take no permit do not change |

The defaults are estimates from an assumed event size of about 1 KiB, not a fleet measurement.
The 10 minute maximum for the TTL is fixed.

**Memory.** The hold is memory only: the gateway never writes it to disk. (An Erlang crash dump is
written by the VM, and whether it contains the held frames has not been checked.)

- The byte budget bounds the encoded size of the held frames, not the memory they occupy. Each
  entry adds about 454 bytes of table overhead beyond its frame, and the retry index adds a
  little more. At the default 250,000 events and 256 MiB the hold can reach roughly 390 MB
  resident. That is an upper bound estimated from a benchmark, not measured on a fleet.
- The hold counts toward the memory shedder's limit. The shedder reads the VM's total memory, so
  held frames bring the node nearer to the point where it suspends the agent listeners (0.75 of the
  memory limit by default; see "Node-wide memory load shedding"). Shedding does not free the
  hold: it drains only by delivery, by a loss that is counted, or by the TTL.
- When `guardian_hold_max_bytes` is not set, the gateway clamps the default to 0.15 of the memory
  limit the shedder uses, but never below 8 MiB. At a 1.5 GiB limit that is about 230 MiB; the full
  256 MiB needs a limit of about 1.7 GiB; under about 53 MiB the 8 MiB minimum applies and a warning
  is logged. A value you set yourself is never clamped.
- Sizing guide: **about 1.5 GiB, as a starting point for a fleet of a few thousand agents, with the
  notification store, the heartbeat buffer and the Guardian hold all full at once, at the defaults.**
  That is an estimate with these assumptions: the gateway's base use is the 235 to 325 MB measured at
  30 agents, plus, for a fleet, an idle per-agent figure that was measured only on a development build
  and is not a sizing figure (about 42 KiB an agent at 5,000 agents, about 35.5 KiB at 20,000: see
  "Idle memory and CPU"); the held stream-status notifications are about 0.9 KB each, so about 160 MB
  at the 180,000 that `sys.config.prod` ships for 60,000 connections (the built-in default is three per
  connection); the heartbeat buffer is 64 MiB; and the Guardian hold is about 390 MB. Those add up to
  about 950 MB before the fleet's own base, which leaves about 550 MB of the 1.5 GiB (my arithmetic:
  5,000 agents x 42 KiB is about 210 MB). For a fleet of 20,000 or more, the headline is not derived:
  add the idle figure per agent to the 950 MB, size for the storm peak, and measure. If your limit is
  much lower, lower `guardian_hold_max` and `guardian_hold_max_bytes` too (the byte budget cannot go
  below 8 MiB). The sum was not measured as one run on any fleet.

**What can still be lost.**

- The hold store is **in memory**. **A restart of the gateway, planned or not,** and a crash, a
  kill or a VM restart of the gateway node each discard every event it holds, and every owed row
  with it (so the gateway forgets which agents it owed a replay, and asks none), and the loss is not
  counted (the counters go with the node, back to 0: a drop of any `yuzu_gw_*_total` series to 0 is
  how a restart shows). `max_over_time(yuzu_gw_guardian_forward_held[...])` before it bounds what was
  held. Restarting the agent's owning process alone (a crash of
  one agent's session process) keeps the held events and the owed row, but a report that arrives
  while the owner is being replaced, up to 5 seconds, is discarded and not counted (#5695). A planned stop does not flush the store in this
  release: it logs how many events it held and they are lost. Restarting only the upstream client
  process inside the gateway loses nothing: the table survives it.
  **Before a planned restart of a gateway**, wait for `yuzu_gw_guardian_forward_held`
  and `yuzu_gw_guardian_owed_agents` to reach 0 (both are sampled once a second), or accept that the
  held events, and the replays the owed agents are due, are lost. During a
  server outage `held` does not fall, so a restart to "fix" the outage discards the events the
  gateway was keeping for it. Do not add a restart to a response to `YuzuGatewayUpstreamSlow`.
- Events the gateway gives up on are counted, not re-sent by the gateway: held past the TTL during a
  long outage, refused at a full store, or refused by the server after
  repeated errors (a report the server answers `INVALID_ARGUMENT` is also retired, but the server
  never sends that on this call). Those with a reason on `returned_total` can be sent again by an
  agent that keeps its own copy (see "Returned and lost" above); no released agent does yet, so
  until one does they are gone from the agent, and `lost_total` is the count of reports the gateway
  cannot get back: `no_custody` counts what an agent's own answer said (it keeps no copy), which the
  gateway does not check any further.
- **Delivered means the server answered `acknowledged=true`, not that it stored the event.**
  The server answers `acknowledged=false` (the gateway's counted retry) ONLY for a fault no device
  can cause: a store or pool failure, or no Guardian store wired. It answers `true` for everything
  else, including a report it did NOT store because it never can: a payload it cannot read, an empty
  rule id, a permanent store failure (an embedded NUL byte, an indexed field too large, an invalid
  byte sequence), an event whose id collides with a stored event that has different fields, a
  `__guard__` frame whose action is not `event`, and a frame that is not a Guardian event. (A detail
  field that is too large is not one of these: the server clears that field and stores the event.)
  The gateway counts these as `delivered`, so `delivered_total` is an upper bound on what the server
  holds. Each refusal is counted on the server (`yuzu_server_guardian_events_rejected_total{reason}`,
  `events_dropped_total` for a collision) and every answer on
  `yuzu_server_guardian_forward_answers_total{result}`; the table of cases is section 7.4 of the
  Guardian design document. The server never answers `INVALID_ARGUMENT` on this call.
- **A server store fault is recovered only within the hold's bounds, and only by a gateway that
  carries the Guardian hold.** A gateway built before the hold (every tag through v0.16.0) forwards a
  report once and ignores the answer, and a directly connected agent (no gateway) gets no recovery
  either: the server does not pass it the outcome of its Guardian events. For a gateway with the hold,
  an `acknowledged=false` answer is a counted retry (backoff 500 ms doubling to 15 s). A report is held
  to the TTL (`guardian_hold_ttl_ms`, 10 minutes) only when the failure is shared (two or more failing
  agents' reports) or nothing upstream succeeded in the last 30 s. A LONE failing report while any
  upstream call, a heartbeat included, still succeeds ends as `returned{attempts}`, or
  `returned{poison}` when other agents' reports were delivered meanwhile. Both are returned and the
  agent is owed a replay. Treat both as lost until your agents keep a copy. A lone report is recovered
  only if the store is back within about 23 s to 45 s of its first failure. That is seven waits of 0.5,
  1, 2, 4, 8, 15 and 15 s, each cut by up to half by jitter, plus up to 5 s of call time per try. The
  fix recovers a store outage shorter than that for a lone report, and shorter than the TTL when
  several agents are failing; a longer outage still ends as counted-lost or returned. Sparse reports
  make the lone case the usual one. One rig run measured this (plain-text hop, synthetic reports,
  no real agents, one gateway, one server): with the database stopped, or a fault on the Guardian
  events table, and heartbeats still being answered, a lone report was returned 29.5 to 40.4 s after
  it was sent in 6 of 6 runs, after 8 tries, and each of the seven waits fell between 0.5 and 1.0
  times its nominal step. With the database paused (a blackhole) the one run took 49.0 s, above the
  45 s figure, because the tries that timed out each waited out the 5 s call deadline, and that report was stored
  once the database returned, so a returned report can also be stored. With nothing else answering
  upstream, 2 of 3 runs were still held after 130 s and were delivered when the database returned (the
  30 s condition above). After a stop that ended 8 s after the send, the report was delivered 13.9 to
  25.9 s after the send in 3 of 3 runs and stored once, because the next retry waits out its backoff
  step and the server's pool kept answering `false` for 2 to 3 s after the database was back. A blackholed database can read at the gateway as a deadline, not as `false` (a refused or
  stopped database answers `false` quickly after a failed connect), so the server's
  `unacknowledged_store_fault` answers can under-read the gateway's `retried{unacknowledged}` during
  an outage. After a long outage, resync the census as in "Reports lost to a server store fault" in the
  [Guaranteed State guide](guaranteed-state.md#reports-lost-to-a-server-store-fault).
- **A replica with a persistent local store fault is never avoided.** An `acknowledged=false` answer is
  not charged to the endpoint's circuit breaker (a deadline on a first send is charged, so a
  blackholed replica can open its breaker), so a server replica whose own store keeps answering
  `false` keeps its share of traffic. A retry is a fresh call: with several server endpoints it
  usually, but not always, lands on another closed endpoint, and an entry that fails on the faulty
  replica while another delivers can end as `poison` after 8 tries. If one server replica answers
  `unacknowledged_store_fault` while the others do not (compare the series per replica), stop that
  replica and repair its database access. Removing the endpoint from the gateway upstream list needs
  a gateway restart, which discards every held report and disconnects the agents on that node (see
  "What can still be lost"); do that only when `yuzu_gw_guardian_forward_held` is 0, and prefer
  stopping the replica. The gateway never avoids a replica that answers `false`, and the server's
  `/readyz` does not steer the gateway. While it keeps answering, the gateway's shared Guardian window shrinks to about 2(N-1) slots for one faulty
  replica of N (2 slots with two replicas, 4 with three; capped at the window maximum; measured with
  two replicas only: median 2, minimum 1; three replicas are derived from the code), so every agent
  behind that gateway delivers Guardian reports more slowly under load. On the rig a burst of 400
  reports drained in 32.7 s with one of two replicas faulty and in 1.1 s with both healthy, and at a
  steady 5 reports a second none was lost but the oldest waited up to 26.8 s. The window grows by 1 per
  delivery and never with time, so after the fault was removed it took about 10 s at 5 reports a
  second to return to 50, and a fleet that sends few reports recovers slowly. A faulty replica is not
  the only way to shrink the window: when many agents report at once and the server's database pool
  is exhausted, a report that waits more than 500 ms for a connection is also answered `false`, so
  load alone can slow delivery the same way until it eases. Watch `yuzu_gw_guardian_forward_window`,
  `yuzu_gw_guardian_forward_oldest_age_seconds` and `yuzu_gw_guardian_forward_retried_total{reason="unacknowledged"}`.
  Nothing server-side can fix this without a wire change; a gateway follow-up is tracked on #10849
  and #10802.
- An event the agent has already handed to the gateway is gone from the agent. Nothing in the agent
  re-sends it after the gateway node dies; that is not covered by the hold.

The counters balance on a node whose upstream process and sessions have not been killed: `accepted` = `delivered`
+ `held` + the events returned with reason `ttl`, `attempts`, `poison` or `crashed` + the events lost with
reason `rejected` or `no_custody` (the reasons that end an event after it was accepted, on whichever
counter each is). The reasons `queue_full`, `bytes_full`, `agent_full`, `peer_full` (returned), `too_large` and
`unavailable`, `no_custody_refused` (lost) are refusals at admission: counted, never accepted, so leave them out of that
sum. A kill of the upstream process (not a stop) between the two calls that end an event for `ttl` or for `crashed` (the
give-up is counted first, then the held entry is deleted) leaves the entry held, and the restart ends it again: one event
can then be counted twice, so after such a kill the sum can be above `accepted`, never below it. A session killed
between adding an event to the hold and counting it accepted does the same by one event (see the capacity
counters above), though its event is then sent: the upstream process queues it after the repair and counts it
recovered (`recovered_total` rises after a counter repair as well as after a restart), and it ends delivered or
given up without ever having been counted accepted. A reading below
`accepted` that is not explained by a restart is a real loss. The `held` gauges are sampled once a second.
The Guardian lane counts as saturated in the backpressure series only at the compile-time limit of 50
forwards in flight, not at a drain window the gateway has lowered (nor at a lower
`guardian_forward_max_inflight`).

Read the counters in [Metrics](metrics.md) (`yuzu_gw_guardian_forward_*`). Any increase of
`yuzu_gw_guardian_forward_lost_total` means at least one Guardian event is gone: sending it again
cannot work. An increase of `yuzu_gw_guardian_forward_returned_total` means the gateway gave up on
an event and handed it back to its agent; it is a loss for any agent that does not keep its own copy
(see "Returned and lost"). `poison` rises for a server or a report fault: look
at the server before the agent. Each counter's `reason` label mixes refusals at admission (never accepted)
and give-ups after acceptance, and an alert should name the reasons it means (the metrics table
lists which is which). The old
`yuzu_gw_guardian_forward_dropped_total` is retired: it stays at 0, so an alert on it never fires.
`yuzu_gw_guardian_owed_agents` and `yuzu_gw_guardian_owed_oldest_age_seconds` fall as agents are
asked and answer (or after 10 minutes without a session), so a rule on the oldest age is meaningful, but a short rise at every server outage is
normal, and no alert ships for any of these series yet.

#### Sizing and recovery time

How fast the gateway can take the reports back is bounded by three things, and the slowest one wins:
how many replays may be out at once (the slots), how fast the server answers (the stream window, so
the round trip and the length of the tail), and the per-address share when the agents share an
address.

**Slots (arithmetic, from the bounds).** A replay counts as a full tail (384 entries, 768 KiB), and a
replay starts only while the hold plus the counted tails is under half of each limit, so the most replays
out at once (a ceiling, not a promise that each tail is admitted) is
the smaller of `(guardian_hold_max_bytes / 2) / 768 KiB` and `(guardian_hold_max / 2) / 384`, rounded
down. A slot is freed when the agent answers `done` (or the replay times out), and the gateway asks for
new replays once a second, at most 200 a tick, so a freed slot is used again at the next tick. One
source address may take only `guardian_hold_peer_divisor` of the hold (a quarter by default) and never
less than two tails, so with every agent behind one address the slots are the byte share divided by
768 KiB, rounded down. Replayed reports are marked `ack1`, so they have **half** that share (see
"Reports from agents that keep a copy"): the last column is that arithmetic, not a measurement, and
the one-address run below was measured before the halving.

| `guardian_hold_max_bytes` | replays out at once | full tails one address can hold (half of its quarter) |
|---|---|---|
| 8 MiB (the floor) | 5 | 1 |
| 64 MiB | 42 | 10 |
| 256 MiB (the default) | 170 | 42 |
| 1 GiB (the ceiling) | 325 at the default `guardian_hold_max` (the entry half: 125,000 / 384), 682 if you raise that to 524,000 | not derived here |

**What was measured** (all of it with a stub server and agents simulated by processes on one machine;
the scale test during the review of the work (the commit it ran at is not recorded), the others on the
review bench at the tip `1fae1bbd28` of the work; **none re-measured since**, and the bench figures are upper bounds, because the simulated
agent answers with no delay):

| What | Where | Result |
|---|---|---|
| 5,000 agents, each replaying a full tail of 384 frames of 1,792 bytes (1.92 million frames), all on one address, server answering in 1 to 2 ms | the scale test `guardian_replay_wave` | drained in 160 s, about 31 agents a second, peak held 65.3 MB against the 67.1 MB one-address bound, nothing refused |
| 20-frame tails, distinct addresses, 5 ms per forward | the review bench | 172 agents a second (5,000 agents drained at 172 a second; the slots, used once a tick, bind) |
| 20-frame tails, distinct addresses, 20 ms per forward | the review bench | 120 a second (the stream window and the round trip bind; the model gives 125) |
| 20-frame tails, one address, 5 ms | the review bench | 85 a second (the address share, 64 MiB / 768 KiB, binds) |
| 384-frame tails, either, 5 ms | the review bench | 21.4 a second (the model gives 26) |
| 384-frame tails, either, 20 ms | the review bench | 6.2 a second (the model gives 6.5) |

From those measured rates, 20,000 agents at the 256 MiB default take about 2 minutes with 20-frame
tails (4 minutes on one address, a figure measured before an address's share for replays was halved), and with full tails about 16 minutes at 5 ms and about 54 minutes
at 20 ms (the review's arithmetic on its own rates, not a further measurement). A full-tail drain of 20,000
agents (16 to 54 minutes) is longer than both the hold's TTL (600 s) and the agent's 900 s resend
age. Neither discards anything from the agent's copy: it drops a report on an `ack`, at its size cap,
at its resend cap, or when it is 7 days old. The 900 s resend is paused from a `hold` until the
replay round ends with `done` or the agent reconnects, and none of this has been exercised against a
released agent yet.

**So the rate is
slots or window over the tail, not slots over a fixed slot life**: small tails go much faster than a
fixed slot life suggests, and a full tail through a server that takes 20 ms a forward is far
slower. A silent agent's counted tail stays for 60 to 180 s before the replay times out,
which lowers the rate by its share of the slots. **These are not promises.** They did not measure
the server's own ingest of the tails, nor the cost of the stream writes to a real agent (the
simulated agents are processes, not connections), nor a device client (none exists yet). Measure your
own fleet before relying on them. A replay wave that lasts for minutes keeps the Guardian lane at its limit of 50 in flight, and
that lane feeds `yuzu_gw_upstream_slow`, so an alert on it may fire with a healthy server (the
review's reading of the code, not tested).

#### A missing drift report

A Guardian drift report that never reached the server leaves a hole in the history of one device:
the device drifted and the server was never told. Work from the counters, in this order, and **do not
conclude that a report was delivered before step 1 has ruled out a restart**.

1. **Did the gateway, or the device's owner process, restart since the report?** A restart of the
   gateway (a crash, a kill, a deployment or a VM restart) discards every held report and every owed
   row and counts none of it: the counters go back to 0, so a series that fell is the sign
   (`resets(yuzu_gw_guardian_forward_accepted_total[...])`, or the container's restart count). The
   largest `max_over_time(yuzu_gw_guardian_forward_held[...])` before the restart bounds what was
   held and gone; no counter says which agent it was. A crash of the one session process that owns
   the device's stream (the owner, #5695) keeps held reports and the owed row, but a report that
   arrives during its replacement, up to 5 seconds, is discarded and not counted. If the report's
   time falls near either, the report is not accounted for by any series below; treat it as possibly
   lost, and ask the device for its own state.
2. **Was the report ever held?** `yuzu_gw_guardian_forward_accepted_total` counts the reports the
   gateway admitted. A report the agent sent that was never accepted was usually refused at admission
   (it can also have been held and sent without an accepted count, after a session was killed mid-admission:
   `yuzu_gw_guardian_forward_recovered_total` rose then, with or without a restart): look at the `reason` of `yuzu_gw_guardian_forward_returned_total` and `..._lost_total` for
   `queue_full`, `bytes_full`, `agent_full`, `peer_full`, `too_large`, `unavailable`, `no_custody_refused`.
3. **Did it end after acceptance?** Compare the same two counters for `ttl`, `attempts`, `poison`,
   `crashed` (returned) and `rejected`, `no_custody` (lost). A `lost` reason means
   the report is gone for good. A `returned` reason hands it back to the agent: it comes back only if
   the agent build keeps its own copy, and no released build does yet, so until one does read it as
   a loss.
4. **Is the device owed?** `yuzu_gw_guardian_owed_agents` counts the agents the gateway owes a
   replay, `yuzu_gw_guardian_owed_unanswered_agents` those that went three replays without
   answering, and `yuzu_gw_guardian_no_custody_agents` those that answered a signal with a failure
   that says they keep no copy (nothing to ask). `yuzu_gw_guardian_replay_gate{reason}` says why replays are
   held back (anything but `open`).
5. **Is the gateway the right place to look?** A report the agent never sent, or sent while it had
   no session, is invisible to all of the above. `yuzu_gw_guardian_sessions_without_peer_key` counts
   sessions the per-address share does not bound.
6. **Still nothing, and steps 1 to 5 found no cause?** The report may have been accepted and counted
   delivered (`..._delivered_total`). "Delivered" means the server answered `acknowledged=true`, which
   is not proof that it stored the event (a report it can never store is acknowledged and counted as a
   refusal), so continue on the server: read `yuzu_server_guardian_forward_answers_total{result}` and
   `yuzu_server_guardian_events_rejected_total{reason}` for what it refused.

#### Pilot residuals

What the first deployment of the hold and replay should expect, stated plainly:

- **Only the hold half has been run against a real device client.** A real agent of today's
  build, armed with a systemd service rule in an isolated rig, was sent a hold during a server
  outage: it answered with a failure, the gateway counted it `no_custody` (`lost{reason="no_custody"}`
  for the next report), the stream stayed up, nothing with a `gwg-` id reached the server, and
  reports were delivered again once the server was back. The first replay can go out in the same
  tick as the first hold, before the agent has answered it; that agent answered both with a
  failure and the second answer was counted on `signal_replies_dropped_total` and changed nothing.
  A replay answered `done` or `busy` has not run against an agent, because no agent release keeps
  a copy yet: everything above about such replays is measured against simulated agents (see the
  table above) and tests. Expect the first pilot to find something.
- **An owner restart discards reports, uncounted** (the 5-second window above), and a gateway
  restart discards the hold and the owed rows, uncounted. Neither can be attributed to an agent.
- **A report the server can never store cycles.** A report that fails on every try is returned
  (`poison`, after eight counted tries) and comes back with each replay, which the gateway spaces
  with a backoff that climbs to 10 minutes, so it comes round about every 11 minutes (a design
  estimate, not measured) until the server refuses it as permanent (`rejected`, only once the server
  change exists), a newer report of its rule replaces it, or an operator acts. The agent half
  drops a report after 8 resends only while acks keep arriving (its `replay_stuck` count); with no ack
  for that agent the cycle stays visible on `yuzu_gw_guardian_owed_oldest_age_seconds`.
- **Agents behind one NAT address, or one IPv6 /64, share one quarter of the hold.** In an outage
  they reach `peer_full` sooner and recover about half as fast. Setting `guardian_hold_peer_divisor`
  to 1 turns the bound off at the price of letting one address take the whole hold; the key is read at
  start, so that needs a gateway restart, which discards the hold and the owed rows: do it only if the
  node's agents can take the disconnect (agents without the #5183 fix stay wedged after a gateway restart); a rise of `returned{reason="peer_full"}` with nearly all sessions at
  one address is the sign.
- **Agents that keep no copy are `no_custody`.** Every released agent answers a signal with a failure, so every
  give-up for them is lost (`no_custody`), and is the expected state of a fleet until an agent that
  keeps a copy is released.
- **Mass rejection is not defended** (see "Mass rejection is not defended at the gateway yet"):
  if the server ever answered `INVALID_ARGUMENT` for valid reports, the gateway would end them one
  at a time as `lost{rejected}`. It cannot happen: the server never sends the status
  on this call and is not to until a rule against it has shipped.

### TLS posture (M1)

> **⚠ SECURITY — do not expose the agent listener (`:50051`) to an untrusted
> network.** The gateway is the command fan-out plane. A plaintext,
> internet-reachable agent listener has **no confidentiality, no integrity, and no
> gateway authentication** — an on-path attacker can inject commands → **remote
> code execution across the fleet**. **One-way (server-authenticated) TLS now
> exists for the agent listener (PKI PR5c)** — enable it (see below) and distribute
> the CA to agents. **Until your deployment turns it on (only the reference gateway compose
> ships it; the cluster, demo and UAT composes are plaintext, see the table
> below), a gateway exposed to an untrusted network MUST**
> either (a) front the gateway at L4 or with TLS passthrough (one TCP
> connection per agent end to end, with the gateway's own agent-listener TLS
> enabled), or with an HTTP/2-terminating proxy configured for connection affinity
> (re-encrypting to the gateway; see
> [Keeping each agent on one backend connection](#keeping-each-agent-on-one-backend-connection)),
> never one that pools backend connections across clients, or (b) keep
> `:50051` on a trusted network (VPN / private subnet / a mesh policy that does not
> terminate HTTP/2; see [Heartbeat admission](#heartbeat-admission)). Direct
> agent→server connections use TLS; this gap is specific to the gateway edge.

| Hop | State | Notes |
|---|---|---|
| gateway → server upstream (`:50055`) | **mutual TLS in `sys.config.prod`; the gateway itself enforces only server verification** | `gateway/config/sys.config.prod` `{https,...}` `default_channel`; CA-issued `default-gateway` leaf, TLS 1.2 floor + AEAD/PFS cipher whitelist. The gateway refuses to boot on `https` without `verify_peer` and a CA of its own, and on a channel mixing `http` and `https`; it does **not** require a client certificate, so mutual TLS holds only where the endpoint carries `certfile` and `keyfile` and the server demands them (SPKI pin, see [Gateway upstream peer authorization](server-admin.md#gateway-upstream-peer-authorization)). Plaintext `http` boots as the lab/UAT posture. |
| agent → gateway (`:50051`) | **one-way TLS (PR5c)** | Server-authenticated TLS, no client cert required (bootstrap-safe). Enabled on the agent listener in `sys.config.prod` via `tls => #{certfile, keyfile, cacertfile, verify => verify_peer, fail_if_no_peer_cert => false, witness_client_cert => true}` in its `grpc_listeners` entry (WP01: the listener asks for a client certificate and only witnesses it for the server, see stage 2a under "Moving the agent edge to mutual TLS"; a certificate is still not required, so it is bootstrap-safe). Of the shipped composes, only `docker-compose.reference-gateway.yml` enables it (#1314, mounting `reference-gateway-sys.config`). The cluster, demo, full-UAT, viz-UAT and sanitizer-UAT composes, and the repo-root `docker-compose.uat.yml`, run plaintext on the shipped default or a UAT/demo `sys.config` (inline in `docker-compose.uat.yml`, mounted as a file by the others); the remaining composes do not run the gateway. Heartbeats and inventory reports are bound to the connection that opened the session's `Subscribe` stream (see [Heartbeat admission](#heartbeat-admission)); the agent listener itself still does not authenticate agents. Client-initiated TLS renegotiation is refused; a proxy or load balancer that renegotiates toward `:50051` loses its connections (see the `tls` key under "gRPC listeners"). |
| server → gateway mgmt (`:50063`) | **strict mTLS + peer authorization: SPKI pin (#1422) and/or the server identity (#6016)** | The privileged command-fan-out plane. Do NOT one-way-TLS it (would be unauthenticated). The secure shape (in `sys.config.prod` / `reference-gateway-sys.config`) is strict mTLS (omit `verify`/`fail_if_no_peer_cert` from the `tls` map) **plus** `auth_fun => fun yuzu_gw_authz:check_mgmt_peer/1` with `{yuzu_gw, mgmt_peer_auth_mode}` choosing what admits the server (an unset key is `pin`; both shipped configs set `identity` with no pin, and `pin` is the explicit mode for certificates without the identity: its SPKI pin from `{yuzu_gw, mgmt_peer_pins}`, the identity URI SAN `yuzu://<install>/server` that the install CA puts on the server's built-in certificate, or either; see [Authorizing the server by its identity](#authorizing-the-server-by-its-identity)) — a CA-issued cert alone (an agent's leaf, the gateway's own leaf) is NOT authorization to command the fleet. The gateway **refuses to boot** with a network-reachable mgmt listener lacking this posture; `{allow_insecure_mgmt, true}` is a lab-rig-only acknowledgement (pair it with an unpublished `:50063`). BYO certs carry no server identity, so set `{mgmt_peer_auth_mode, pin}` and point `mgmt_peer_pins` at your server cert (`{cert_file, ...}`) or paste its SPKI SHA-256 (`{spki_sha256, "..."}`) — the cert **must carry the `serverAuth` EKU** or the pin rejects it (`missing_server_auth_eku` in the gateway log); list old+new pins to overlap a rotation. Pin-list edits (adding/removing an entry) require a gateway restart; only a `{cert_file, Path}` target's file **content** re-reads live without one — within `mgmt_pin_refresh_ms` (default 5 s, see "Management-pin refresh"): the `yuzu_gw_mgmt_pins` watcher re-reads the file on its own timer (comparing a SHA-256 of its contents, so a new key of the same size with a preserved mtime is still picked up) and the per-stream check reads its published key, never the file, so a rotated server leaf can be refused for up to one interval (fail closed). The server does not retry a refused command: it fails terminally as `gateway_unauthenticated` and must be submitted again (#5988 tracks a server-side retry). |

TLS is configured in two places: the `tls` map of each `grpc_listeners` entry (the
two listeners) and the `{yuzu_gw, [{upstream_client, ...}]}` entry (the upstream channel;
it was `{grpcbox, [{client, ...}]}` before 2026-10-11, and a leftover block under that
name refuses boot). The
old `{tls, [...]}` advisory key under `yuzu_gw` was removed in PKI PR5 and does
**nothing**. To enable upstream mutual TLS, copy the `{https,...}` channel of
`upstream_client` from `gateway/config/sys.config.prod`. A listener without a `tls`
map is plaintext, and a `tls` map must carry all three of `certfile`, `keyfile` and
`cacertfile` or the gateway refuses to boot.

Do not turn on client-certificate enforcement on the agent listener by adding an
`auth_fun`: see [Moving the agent edge to mutual TLS](#moving-the-agent-edge-to-mutual-tls)
for what exists and what does not. Full detail: `docs/pki-architecture.md` "Gateway TLS".

#### Kernel TLS on the agent listener (`ktls`)

`tls => #{..., ktls => true}` on the agent listener's entry changes HOW the gateway
terminates TLS, not what the agents see: OpenSSL runs the handshake (a NIF,
`yuzu_gw_ktls_nif`), hands the session keys to the Linux kernel (kernel TLS,
`TCP_ULP "tls"`) and frees its own state, so after the handshake the gateway keeps
no TLS library state and no `ssl` processes per agent connection. The kernel
encrypts and decrypts the records (about 4 KB of kernel memory per idle connection). The
default is `false`: OTP `ssl`, as before. Nothing in the shipped configurations
turns it on. It stays off by default until the release packages carry the NIF;
the plan is then to make it the default.

**Support status: experimental, opt-in, container images only.** The NIF is built
into the gateway images; the release tarball and the `.deb`/`.rpm` packages are built
without it, and the release fails if it is found in one, so `ktls => true` on a
package install refuses to start (`ktls_nif_not_loaded`); carrying the NIF in the packages is planned, not done. Keep
pilots and production on OTP `ssl` until this mode is declared supported. A stricter
agent-listener posture (TLS 1.3 only, a hybrid post-quantum key exchange, a required
client certificate, ML-DSA certificates) is planned as a separate later change, not
part of this mode; today it is TLS 1.2 only, like the `ssl` path.

What it requires, all checked when the listener starts (the gateway refuses to boot
rather than fall back to OTP `ssl`):

- **Linux 5.1 or later with the `tls` kernel module** (AES-256-GCM kernel TLS
  arrived in 5.1; tested only on a 7.2 kernel; check that your distribution ships `tls.ko`,
  which some put in an extra-modules package). Load it on the host (`modprobe tls`, and
  `echo tls > /etc/modules-load.d/tls.conf` to keep it across reboots). A container
  cannot load it: without `CAP_NET_ADMIN` the kernel refuses to auto-load the module,
  so it must already be loaded on the host. The listener tests the kernel with one
  loopback connection of its own and refuses to start with
  `{ktls_kernel_refused, 2}` (ENOENT) when the module is missing. That test only
  attaches the `tls` layer: a kernel that has the module but not AES-256-GCM in
  both directions starts, and then fails every handshake's key install (counted
  `install_failed`), so check the kernel version. macOS and Windows have no kernel
  TLS: there the listener always refuses. Not tested: Docker's default seccomp
  profile with the reference compose's `cap_drop: [ALL]`, a Kubernetes
  `restricted` pod, and SELinux enforcing on RHEL. The calls are `setsockopt`
  `TCP_ULP` and `SOL_TLS` on the gateway's own sockets; check them on your
  platform before relying on it.
- **The NIF.** It is built by `rebar3 compile` on Linux when a C compiler, the
  kernel UAPI headers and the OpenSSL 3 headers are present (Debian/Ubuntu
  `libssl-dev`, RHEL/Rocky `openssl-devel`, Alpine `build-base openssl-dev
  linux-headers`); the gateway images build it, and their build fails without it.
  A build host without the headers skips it with a NOTICE, and a `ktls => true`
  listener on that build refuses to start with `ktls_nif_not_loaded`. It links the
  host's `libssl.so.3` and `libcrypto.so.3` (in the image, the image's).
- **One of the agent listener's two postures.** One-way (`verify => verify_none`)
  or witnessing (`verify => verify_peer, fail_if_no_peer_cert => false,
  witness_client_cert => true`, the shipped posture). On a witnessing listener the
  NIF does what OTP `ssl` does: it asks for a client certificate naming the CAs of
  `cacertfile`, never requires one, never judges its chain, and still checks the
  client's proof that it holds the certificate's key; the leaf is forwarded to the
  server as `gateway_attested_peer_cert_pem` exactly as on the `ssl` path. A
  mutual-TLS map (`verify_peer` with `fail_if_no_peer_cert` true, the default when
  `verify` is unset) is refused: the NIF verifies no chain.
- **The agent listener only, one per gateway.** Not on a listener that routes the
  `ManagementService` (`ktls_only_on_agent_listener`).
- **An AES-256-GCM suite.** Kernel TLS here supports TLS 1.2
  `ECDHE-ECDSA-AES256-GCM-SHA384` (what agents negotiate with the generated EC
  certificates) and `ECDHE-RSA-AES256-GCM-SHA384`. The other suites of `ciphers`
  are dropped; a `ciphers` list with neither refuses boot (`ktls_no_cipher`).
  Suites must be given as OpenSSL name strings: an OTP suite tuple in `ciphers`
  never counts as one.
- **A full-chain `certfile`.** The NIF sends the chain that `certfile` holds and
  nothing more. OTP `ssl` adds intermediates it finds in `cacertfile`; the NIF does
  not, so a leaf issued by an intermediate needs that intermediate in `certfile`
  (the generated default certificates are issued by the root, and need nothing).
- **No `delay_send`, in `listen.socket_opts` or as the VM's default (`kernel`
  `inet_default_listen_options`)** (`ktls_delay_send`): the last
  handshake flight must have left the gateway before the kernel takes over the
  sending side.

What differs from the OTP `ssl` path:

- The listener reads `certfile`, `keyfile` and (when witnessing) `cacertfile` once,
  and checks them every 60 seconds; a change builds a new context for the handshakes
  that start after it (a NOTICE line). Files that cannot be read, or a change that
  does not build, keep the current context. That logs one WARNING per failure
  state, not one per minute (a failed build is still retried every minute), and
  a NOTICE once a context builds again. With `ciphers` unset the
  suites follow the new certificate's key type, so a rotation from an EC key to an
  RSA key works. Connections already up are not affected.
- The ECDHE groups are X25519, P-256 and P-384 (OTP `ssl` also offers P-521, X448
  and the Brainpool curves). A client that offers none of the three fails the
  handshake.
- The cryptographic module is different. On the `ssl` path OTP's `crypto`
  (OpenSSL, as built into the image) does all of TLS. With `ktls => true` the
  handshake runs in OpenSSL's `libssl`/`libcrypto` with the default provider (no
  FIPS provider is loaded), and the record encryption runs in the Linux kernel
  crypto API, a separate module. FIPS mode is claimed for neither.
- After the handshake a TLS alert, a `close_notify` or a renegotiation request from
  the agent ends the connection, and the gateway closes without sending
  `close_notify`. Agents do not send any of these on a live connection. A TLS 1.3
  KeyUpdate would end it too (the listener is TLS 1.2 only).
- No session resumption and no tickets (the `ssl` path has none either).
- `PROXY` protocol (`origin => #{mode => proxy_protocol, ...}`) works as on the
  `ssl` path: the header is read before the handshake, so the client certificate
  still reaches the gateway.

**Checking it is on.** The listener's `up` log line reads `ktls=true`. Handshake counts since
boot: `yuzu_gw_ktls:stats()` in a remote shell (`ok`, `tls_refused`, `closed`,
`install_failed`); they are not exported as metrics yet, and a failed handshake
writes no log line. `/readyz` reports a `ktls` check that fails when a
`ktls => true` listener has no live context, the NIF is not loaded (loading a new version of the gateway code at runtime
unloads it; connections are then refused without a crash report), or the kernel
stopped taking kernel TLS (re-probed every minute, so a `tls` module unloaded
after boot shows within about a minute, with a WARNING; only the kernel's own
refusal counts, and a probe that fails for another reason keeps the last answer).

**Refusals at start.** The first four rows are configuration checks: the
gateway refuses to boot with `Refusing to start: invalid {yuzu_gw, grpc_listeners}`
and the reason. The rest are `listen_failed` reasons in the boot log.

| Reason | Cause | Fix |
|---|---|---|
| `ktls_requires_one_way_or_witness` | a mutual-TLS map | one-way or witnessing posture |
| `ktls_only_on_agent_listener` | the listener routes `ManagementService` or has an `auth_fun` | only on the agent listener |
| `{ktls_no_cipher, _}` | no AES-256-GCM suite in `ciphers` | add one, as a name string |
| `ktls_delay_send` | `delay_send` in `socket_opts` (a configuration check), or VM-wide in `inet_default_listen_options` (refused at listen) | remove it |
| `{ktls_kernel_refused, 2}` | `tls` module not loaded | `modprobe tls` on the host, and the `modules-load.d` line |
| `ktls_nif_not_loaded`, `{ktls_nif_not_loaded, _}` | NIF not built (a package install: the packages are built with the NIF disabled; or a source build on a host without the headers) | use the gateway image |
| `{ktls_ctx, _}` | OpenSSL refused the certificate, key or CA files | check they are a readable PEM chain and its matching key |
| `{ktls_probe, _}` | the loopback socket that tests the kernel could not be opened | check file-descriptor limits, then restart |
| `{ktls_listener_exists, _}` | a second kTLS listener on the node | one per gateway |

**Turning it off.** Set `ktls => false` (or remove the key) and restart the
gateway. Nothing is stored; agents reconnect with a full handshake on the `ssl`
path. Upgrades are restart-based: hot-loading `yuzu_gw_ktls_nif` (`l/1`, a relup)
unloads the NIF and every new kTLS handshake then fails until a restart.

#### Enabling agent-listener TLS — order of operations + caveats (#1244)

One-way TLS on the agent listener only helps if the **agent dials TLS and
verifies the CA**. A listener doing TLS while agents still dial plaintext (or dial
TLS without pinning the CA) is either inert or **MITM-able** — if the gateway leaf
chains to a *public* CA and the agent falls back to the system trust store, any
publicly-trusted impostor cert for the dial host is accepted. The agent half (CA
distribution + TLS-dial wiring + a fail-closed guard when no CA can be pinned,
#1303) is shipped, and the reference gateway compose (#1314) is the worked example. The
flag-day order below still applies when you enable the listener on an existing fleet.

**Flag-day upgrade order (enabling the listener disconnects every plaintext agent
at once — there is no dual-listen transition):**

1. **Distribute the CA** (`default-gateway`'s issuing CA, i.e. the install root)
   to every agent's `--ca-cert` / cert dir.
2. **Reconfigure agents** to dial the gateway over TLS and verify that CA.
3. **Only then flip the listener** to TLS by adding the `tls` map to its entry (as in `sys.config.prod`).

Reversing the order strands the fleet until every agent is re-pointed.

**Compromised-gateway caveat:** one-way TLS authenticates the **gateway to the
agent**, not the agent to the gateway. It closes the on-path eavesdrop/inject of
the plaintext edge, but a *compromised gateway itself* can still inject commands
to the fleet — the compensating control is app-layer: the enrollment approval
workflow. (The server also accepts gateway-authoritative `gateway_observed_peer`
attribution, which the gateway now sets itself for every registration; see
[Client addresses behind a proxy](#client-addresses-behind-a-proxy). It is
attribution, not authentication: a compromised gateway, and a host listed in a
listener's `origin.sources`, can assert any source address.)
Full cryptographic agent-to-gateway identity (so the gateway can't forge an
agent) is tracked in the through-gateway attestation work (#1292, design in
#5578); no release is committed.

#### End-to-end enablement runbook (manual / interim)

Of the shipped composes, `docker-compose.reference-gateway.yml` already ships
one-way TLS on the agent listener (#1314). The cluster
(`docker-compose.reference-gateway-cluster.yml`), demo, full-UAT, viz-UAT and
sanitizer-UAT composes, and the repo-root `docker-compose.uat.yml`, use the shipped default or a UAT/demo `sys.config` and
are plaintext (the automated flip for those is tracked in issue **#1289**). To
stand up an **encrypted** agent↔gateway↔server stack from the
current artifacts today, wire it by hand in this order:

```bash
# 0. Server first boot generates the install CA + default-gateway leaf under the
#    cert dir. If agents reach the gateway by a name/VIP, mint the leaf with that
#    SAN so SNI verification passes:
yuzu-server --cert-san dns:gateway --cert-san dns:gw.corp.example
#    (repeatable; dns:/ip: prefixes, or a bare value auto-classified. Copy the
#    issuing CA out for step 2:)
cp /etc/yuzu/certs/default-ca.pem ./install-ca.pem   # or GET /api/v1/ca/root

# 1. Point the gateway's upstream at the server over mutual TLS (PR5) and turn on
#    the agent-listener one-way TLS (PR5c) — both live in sys.config.prod:
#      {yuzu_gw,[{upstream_client,#{channels=>[{default_channel,[{https,...,[{certfile,...},...]}],#{}}]}}]}   % upstream mTLS
#      grpc_listeners agent entry: tls => #{certfile, keyfile, cacertfile,
#                                   verify=>verify_peer, fail_if_no_peer_cert=>false,
#                                   witness_client_cert=>true}

# 2. Distribute install-ca.pem to every agent and have them dial the gateway over
#    TLS, verifying that CA:
yuzu-agent --server gateway:50051 --ca-cert /etc/yuzu/install-ca.pem \
           --enrollment-token "$TOKEN"

# 3. ONLY after every agent has the CA + dials TLS, flip the listener live
#    (restart the gateway). Enabling it ahead of step 2 disconnects the fleet.
#    A restart disconnects every agent on the node, and agents without the #5183
#    fix stay wedged after it, so do it only if they can take that.
```

Verify: the gateway boot log shows `tls` posture (not `plaintext`); an agent
connects and enrolls; `openssl s_client -connect gateway:50051` presents the
`default-gateway` leaf. Direct agent→server connections (no gateway) use TLS and
need none of this.

### Authorizing the server by its identity

The management listener (`:50063`) carries the server's command fan-out to every agent the
gateway holds, so it must admit the server and nothing else. TLS proves only that the peer holds
a certificate from the install CA, and that CA also signs every agent leaf and the gateway's own
leaf, so CA membership is not authorization. Until #6016 the only thing that told the server
apart was a pin on the SHA-256 of its public key (`mgmt_peer_pins`, #1422). The gateway can now
also admit the server by an **identity**: the URI Subject Alternative Name
`yuzu://<install>/server`, which the install CA puts on the server's built-in
`default-server.pem` and on nothing else. An agent's certificate carries
`yuzu://<install>/agent/<id>` and the gateway's own leaf carries no URI, so holding either does
not give a peer the server's identity. `<install>` is the upper-case SHA-256 of the install CA
certificate with the colons removed, the same value the agent URIs use. The decision record is
`docs/adr/2004-gateway-mgmt-server-identity.md`.

**Modes.** `{yuzu_gw, mgmt_peer_auth_mode}` chooses what admits the server:

| Mode | Admits | Selected when |
|---|---|---|
| `pin` | an SPKI pin from `mgmt_peer_pins`, as before #6016 | the key is unset (always), or set to `pin`: required for bring-your-own certificates, `--no-default-certs` and a server given its own `--cert`/`--key` |
| `identity_or_pin` | the identity **or** a pin | only when you set it: the explicit transition mode |
| `identity` | the identity, **and** any pin that is configured (a configured pin must also match) | only when you set it; both shipped reference configs do |

An unset mode is always `pin`, so an existing configuration changes nothing until its operator sets
the key; the boot logs a WARN that the mode was defaulted, and a later release may make the
identity the default for an unset key. The release N+1 change is the shipped reference configs,
which now set `identity` with no pin: an own-certificate installation (bring-your-own
certificates, `--no-default-certs`, a server given its own `--cert`/`--key`) that takes or copies
them is refused `no_uri_san` until it sets `{mgmt_peer_auth_mode, pin}` and keeps its pin. If
`{yuzu_gw, mgmt_peer_identity}` is set while the mode is `pin`,
the identity is ignored and the boot logs a warning that says so.

**Choosing a mode.**

| | `pin` (the default when the key is unset) | `identity_or_pin` | `identity` (what the shipped configs set) |
|---|---|---|---|
| Choose it when | You use bring-your-own certificates (`--cert`/`--key`), `--no-default-certs` or a corporate CA, or you keep the CA key apart from the server key and want a pin to be what admits | You are moving a default-certificate install to the identity and want the pin as a fallback while you watch `yuzu_gw_mgmt_auth_admitted_total` | The install CA is the Yuzu one, the move has been checked (see "Rolling it out"), and you want a key renewal with no gateway action. Add a pin if the CA key is kept apart from the server key |
| A server key renewal needs | The pin to follow the new key. Until it does, the new leaf is refused `pin_mismatch` (up to `mgmt_pin_refresh_ms` for a `cert_file` pin) | Nothing: the identity admits the renewed leaf whatever the pin says | Nothing without a pin. With a pin, the pin must follow the renewal |
| Who can command the fleet | A holder of the server's private key | A holder of the server's private key, or anyone with a certificate from the install CA that carries the server URI (a CA-key holder can mint one) | Without a pin, a CA-key holder. With a pin, a peer that has both the pinned key and a certificate carrying the URI (the server's own certificate is both) |
| A certificate is withdrawn by | Replacing the pinned file (within `mgmt_pin_refresh_ms`), or removing the entry and restarting the gateway (only if its agents can take the disconnect); or `mgmt_peer_denied` and a restart With `mgmt_crl_source` set, the CA's CRL also withdraws it, with no restart (see "Withdrawing a server certificate"). | `mgmt_peer_denied` and a restart (only if the agents can take the disconnect). Replacing the pinned file withdraws only the pin path; a leaf that still carries the URI is admitted by the identity With `mgmt_crl_source` set, the CA's CRL also withdraws it, with no restart (see "Withdrawing a server certificate"). | `mgmt_peer_denied` and a restart (only if the agents can take the disconnect). With a pin, replacing the pinned file also withdraws the key. A restart disconnects the node's agents; do it only if they can take it, because agents without the #5183 fix stay wedged With `mgmt_crl_source` set, the CA's CRL also withdraws it, with no restart (see "Withdrawing a server certificate"). |
| Default | Yes, when `mgmt_peer_auth_mode` is unset | No | No (the shipped configs set it) |

**Admission order.** For every management stream the gateway decodes the peer certificate,
requires the `serverAuth` extended key usage, applies the mode (the identity, a pin, or either),
and finally checks the deny-list. The identity matches when **any** URI SAN of the certificate
is byte-for-byte equal to the resolved identity: no case folding, no normalisation and no prefix
match (an agent's URI shares the `yuzu://<install>/` prefix and does not match). In
`identity_or_pin`, when both paths fail and pins are configured, `no_uri_san` and
`identity_mismatch` are reported as the pin's reason (`pin_mismatch` or `no_pins_resolved`), so the
existing pin alerting keeps its meaning through the transition. `identity_unresolved` is the
exception: when the gateway could not resolve the identity and the pin does not admit the peer,
the reason reported is `identity_unresolved`, because that is a gateway configuration defect and
not a rotation. `revoked` is always reported as itself. With no pins configured the identity's
own reason is reported. A pin that never resolved (a typo'd fingerprint, an unreadable pin file)
is counted on `yuzu_gw_mgmt_auth_pin_unresolved_total` and raises `YuzuGatewayMgmtPinUnresolved`
whenever pins are configured, **including while the identity is admitting the traffic**, so a
dead fallback pin is seen before the day it is needed. The deny-list check reads the
certificate's serial; when a deny-list is configured and the serial cannot be read, a peer that
would otherwise be admitted is refused (`revoked`). With an empty deny-list the serial is not read.

**Rejection reasons.** The identity modes add four reasons to the closed set counted on
`yuzu_gw_mgmt_auth_rejected_total{reason}` (fourteen in all with the three the CRL adds, listed under "Withdrawing a server certificate"): `no_uri_san` (the certificate has no
URI SAN), `identity_mismatch` (it has URI SANs but none is this install's `/server`),
`identity_unresolved` (the gateway could not resolve the identity it must match) and `revoked` (the
serial is in `mgmt_peer_denied`). All four raise `YuzuGatewayMgmtAuthRejected`, not
`YuzuGatewayMgmtPinMismatch` (and `no_uri_san` and `identity_mismatch` also raise the critical
`YuzuGatewayMgmtIdentityOutage` when the gateway admitted nothing in the same five minutes), but which of them you see depends on the mode: `revoked` is reported
in every mode, and so is `identity_unresolved` wherever the identity is needed and no pin admits the
peer. In `identity_or_pin` with pins configured (the transition mode) a peer that fails both
paths because of `no_uri_san` or `identity_mismatch` is reported with the pin's reason, so those two
reach `YuzuGatewayMgmtAuthRejected` only when no pin is configured (or in `identity` mode). `yuzu_gw_mgmt_auth_admitted_total{method}` counts the streams let in, by
`identity` or `pin`, so you can see which path carries the traffic before you narrow the mode.

**Where the identity comes from.** It is resolved once at boot and published for the per-stream
check, which does no I/O. Set `{yuzu_gw, mgmt_peer_identity}` to state it
(`"yuzu://<install>/server"`). Otherwise the gateway derives it from the `cacertfile` of each
management listener, and only when that file holds exactly one certificate (the identity is the
upper-case hex SHA-256 of that certificate's DER, between `yuzu://` and `/server`). With a CA
bundle, or when the file is empty, unreadable, half-written or absent, nothing is derived: the
identity is unresolved and fails closed (`identity_unresolved`), so set it explicitly. Two
management listeners that derive different values refuse boot.

To state it explicitly, take the SHA-256 fingerprint of the CA file the management listener
trusts (its `cacertfile`):

```
openssl x509 -in <cacertfile> -noout -fingerprint -sha256
sha256 Fingerprint=AA:BB:CC:...:FF
```

Strip the colons and **keep the upper case**: `yuzu://AABBCC...FF/server` (64 hex digits between
`yuzu://` and `/server`). The server reports the same value, with the colons, as `tls.ca_fingerprint`
in the body of `GET /health` (see the REST API reference), and the comparison is byte-exact, so a
lower-case copy matches nothing; the boot logs a warning when an explicit value differs from the one
derived from the listener's `cacertfile`, and adds a hint when they differ only in letter case.

An identity over a `cacertfile` that is **not demonstrably exactly one readable certificate** (more
than one, or empty, unreadable or half-written at boot) also refuses boot
(`identity_over_ca_bundle`), unless the mode is `identity` and at least one pin is configured. The
listener reads the file again when it starts, so a guard that passed on a file it could not read
could be raced by whatever the listener then finds. If the file is simply unreadable or the path is mistyped (the CRITICAL line still names `identity_over_ca_bundle`), fix the path or its permissions, or stay in `pin`; the listener could not start its TLS on that file either. Every CA in a bundle could mint the identity,
so the pin must also match, and a holder of another bundle CA's key, who has no server key, is
still refused. A plaintext listener with no `cacertfile` is not judged.

**Appending a corporate CA to `default-ca.pem` (the shipped `identity` config).** Under mode
`identity` with no pin and no explicit `mgmt_peer_identity` (what the shipped reference configs
set), a `cacertfile` that is a bundle, or is empty, truncated or missing, derives no identity, and
on a non-loopback management listener the gateway **refuses to boot** (`Refusing to start`, naming
`no_mgmt_peer_identity`): the whole node goes down, not just the command plane. Before you append
a CA to that file, set `{yuzu_gw, mgmt_peer_identity}` explicitly **and** add a pin of your
server certificate (an identity over a bundle needs mode `identity` with a pin), or use mode
`pin`. The same warning is in the upgrade guide, with the single-certificate corporate CA case
(the identity is a value anyone can compute from that CA's public certificate, so use `pin`).

A complete example (the identity line is optional; leave it out to derive it):

```erlang
{yuzu_gw, [
    {mgmt_peer_auth_mode, identity_or_pin},
    {mgmt_peer_identity, "yuzu://AABBCC...FF/server"},
    {mgmt_peer_pins, [{cert_file, "/etc/yuzu/certs/default-server.pem"}]},
    {mgmt_peer_denied, [{serial, "0A1B2C"}]}
]}
```

**The boot log reports the outcome.** One INFO line, written once:

```
Management peer authorization: mode=identity_or_pin identity=resolved pins=1 denied_serials=0
Management peer authorization: mode=pin identity=not used (mode pin) pins=1 denied_serials=0
```

`identity=` reads `resolved`, `unresolved`, or `not used (mode pin)`. A WARNING says so when a mode
that needs the identity could not resolve it (in `identity` every peer is then refused; in
`identity_or_pin` only a pinned key is admitted); it is written only where a management listener
runs the authorization, so a lab-rig plaintext listener never warns. A second WARNING says the
identity is ignored when `mgmt_peer_identity` is set but the mode is `pin`, and a third says an
explicit `mgmt_peer_identity` differs from the identity derived from the listener's `cacertfile`.
When the deny-list is not empty, an INFO line prints it as the upper-case hex it parsed to, at most
20 entries and then `...`. An exposed management listener whose mode has no way left to admit the
server (no pin in `pin`, no resolved identity in `identity`, neither in `identity_or_pin`) refuses
to boot, with the defect `no_mgmt_peer_pins`, `no_mgmt_peer_identity` or
`no_mgmt_peer_pins_or_identity` named in the log. A configuration the gateway cannot read refuses
to boot with a CRITICAL line naming `{bad_mgmt_peer_auth_mode,V}`, `{bad_mgmt_peer_identity,V}`,
`{bad_mgmt_peer_denied,...}`, `{bad_mgmt_peer_pins,V}` (`mgmt_peer_pins` is not a list), `identity_ambiguous` or `{identity_over_ca_bundle,Mode}`. A
half-written `cacertfile` does not crash that check; it counts as "not one certificate".

**Withdrawing a certificate.** An identity does not withdraw itself: once a leaf carries
`/server`, removing a pin does not remove it. `mgmt_peer_denied` (an entry such as
`{mgmt_peer_denied, [{serial, "0A1B2C"}]}` in the `{yuzu_gw, [...]}` list of `sys.config`)
lists serial numbers the gateway refuses in every mode (reason `revoked`), keyed on the serial
and never on the key because the server re-issues its leaf over the **same** key (the built-in
upgrade to add the identity does exactly that, and revokes the old serial as `superseded`), so a
key-based entry would also refuse the replacement. The list is read at boot: a change takes
effect when the gateway next restarts, which disconnects the agents on that node. Apply it only
if those agents can take the disconnect, because agents without the #5183 fix stay wedged after
a gateway restart. A gateway that sets `mgmt_crl_source` applies the CA's revocations itself,
without this list (see "Withdrawing a server certificate"); the list remains the way to refuse a
certificate the CA has not revoked, and the only way where no source is set.

*Getting the serial right.* The serial must be the **full** hex. Either read it from the certificate:

```
openssl x509 -in default-server.pem -noout -serial
serial=0A1B2C3D4E5F60718293A4B5C6D7E8F901234567
```

(use what follows `serial=`; it has no colons and nothing else needs stripping), or take the
`serial_hex` field of the CA inventory, `GET /api/v1/ca/issued` (permission `Security:Read`; see the
REST API reference). **Do not copy a serial from the dashboard CA table:** it shortens a serial of
more than 16 characters to its first 16 followed by an ellipsis. The format is bare hex, 1 to 40
digits, in either case, with no `0x` and no colons. A **decimal** serial is read as hex (255 would
be read as 0x255), so check what the gateway understood: when the list is not empty the boot logs it
as the upper-case hex it parsed to ("Management peer deny-list"), and that is what is denied.

*Two cautions.* Do not put the serial of the certificate the server is **currently presenting** in
the list unless you mean to refuse it: every command then fails `revoked`, and the server does not
retry. And keep `sys.config` in version control with a ticket or reference beside each serial; the
gateway keeps no record of who added an entry or why.

**Rolling it out.** An installation that keeps its own `sys.config` keeps its pin behaviour across
the upgrade: an unset mode is `pin`. From release N+1 the shipped reference configs set `identity`
with no pin, so the change reaches you only if you take or copy one. If you use bring-your-own
certificates, `--no-default-certs` or a server given its own `--cert`/`--key`, **set `pin` and keep
your pin before you take the reference config**: those certificates carry no identity, and under
`identity` every command is refused (`no_uri_san`).
To move a pin installation to the identity (for a deployment whose CA is the Yuzu install CA;
see the trust paragraph below):

1. Upgrade the server to a release that mints the identity and confirm
   `yuzu_server_identity_uri_present` is `1` on every replica (alert
   `YuzuServerIdentityUriAbsent`). That is necessary and not sufficient: see step 3.
2. Set `{mgmt_peer_auth_mode, identity_or_pin}` on the gateway and keep the pin. (Before
   release N+1 the reference configs shipped `pin`; one you copied then still says so, and an
   unset key is `pin` too.)
3. Set `identity` only when **both** of these hold; neither is sufficient alone. (a) The gauge
   reads `1` on every server replica. The gauge is set once, when the server boots, and describes the
   file `default-server.pem`. It does not see which certificate the server presents to the gateway (a
   server given its own `--cert`/`--key` presents that one, even while default certificates stay
   active for another listener and the gauge still reads `1` for the default file; the gauge is
   absent only when no surface uses the built-in certificates), and a replica on
   the previous binary does not export it. (b) Real command traffic has gone through the gateway
   and `yuzu_gw_mgmt_auth_admitted_total{method="identity"}` moved while `{method="pin"}` did not.
   `{method="pin"}` standing still on an idle gateway proves nothing, so send commands first.
   The pins may then be dropped or kept as an extra constraint. Keep in mind that a pin kept
   in `identity` mode must also match.

**Compose installs** (`deploy/docker/docker-compose.reference-gateway.yml`; services `server`, `gateway`, `agent`, `ca-export`, `postgres`). Order it so the gateway keeps its OLD config while the server moves: (a) upgrade the SERVER FIRST, and only the server and the other non-gateway services: `docker compose pull`, then `docker compose up -d --no-deps server` (add `agent` and `ca-export` if you run them from the same compose file), so the gateway keeps its old image AND its old config (an unset mode means `pin`: nothing changes); do not `git pull` the new config over a running gateway's bind-mounted file before step (c) (keep a copy of the new config aside); (b) confirm `yuzu_server_identity_uri_present` is `1` (and, if you can, that the certificate the server presents to the gateway is `default-server.pem`); (c) then change the gateway's image and config TOGETHER in ONE restart, one gateway first: put the new reference config in place and run `docker compose up -d --force-recreate --no-deps gateway` (compose does not restart a container because a bind-mounted file changed, so a plain `up -d` after replacing the file does nothing); that is a gateway restart, so do it only if its agents can take the disconnect, because agents without the #5183 fix stay wedged; watch `yuzu_gw_mgmt_auth_admitted_total{method="identity"}` move and `yuzu_gw_mgmt_auth_rejected_total` stay flat, then do the rest.

**Key renewal needs no gateway action.** Every path that re-issues the default server leaf mints
the identity: first boot, the regenerate path (an unusable or expired set, including a `default-marker.json` re-key),
the B-2 re-root self-heal and a CA re-root all go through
`complete_default_cert_set` in `server/core/src/default_certs.cpp`, which adds the
`yuzu://<install>/server` URI to the `default-server` leaf, and the in-place upgrade of an older
set adds it too. There is no automatic expiry renewal (the default leaves are long-lived).

Changing the mode is a change of `sys.config`, read at boot, so it applies when the gateway next
restarts; do that only if its agents can take the disconnect (agents without the #5183 fix stay
wedged after a gateway restart).

**Rolling back.** A gateway binary from before #6016 ignores `mgmt_peer_auth_mode`,
`mgmt_peer_identity` and `mgmt_peer_denied`: they are read key by key, and nothing in the older
binary reads them. Three consequences. (i) The deny-list is **not honoured** after a rollback: a
withdrawn serial whose key is still in a pin is admitted again, with no signal. (ii) If the node
has no pins (dropped for `identity`, or `identity_or_pin` running on the identity alone; the reference
configs from release N+1 ship no pin), the older
binary refuses to boot (`no_mgmt_peer_pins`) and the command plane for that node is down. (iii) The rollback is itself a gateway restart, which
disconnects the node's agents: do it only if they can take the disconnect, because agents without
the #5183 fix stay wedged after a gateway restart. Before you roll back, put the pins back (and the
contents of any pin file) and make sure they match the key the server presents NOW (a literal
`spki_sha256` pin may be stale after a key renewal made while you were on the identity; a
`cert_file` pin follows the file), or the older binary refuses the server as `pin_mismatch`. Check
each serial that was withdrawn against the CA inventory, and re-key the server (or accept the
re-admission) for any withdrawn serial whose key is still pinned. The
sentence "rolling back is safe, an older build ignores the extra URI" in the PKI document is
about the **server** certificate and does not apply to the gateway.

**What this changes about trust.** A pin needed the server's **private key**. The identity needs
only a certificate that the install CA signed with that URI, so whoever holds the CA key (or can
make the server's signer mint it) can command the fleet without the server key. In the default
deployment the CA key and the server key are both `0600` files in the same certificate directory
on the server host (the directory is `0700`, or `0750` with `--cert-group`; of the private keys only
the gateway's is group-readable, and the compose gateway container mounts the volume read-only and
cannot read the CA or server key), so little changes. A deployment that guards the CA key separately from the server key loses that
separation on this hop in `identity_or_pin` and `identity`; it should stay in `pin`, or use
`identity` **with** a pin, which requires both.

**The identity trusts the issuing CA's issuance policy.** The install CA mints the server URI
only onto the server's built-in leaf, and that is enforced in code. A CA that does not enforce it
makes the identity something a requester can obtain: a bring-your-own corporate CA that lets a
requester choose a URI SAN with serverAuth, or any CA in a `cacertfile` bundle. For a bundle, the
gateway refuses to boot unless the mode is `identity` with a pin (`identity_over_ca_bundle`), so a
holder of another CA's key still needs the server key. For a single-certificate corporate CA the
gateway cannot tell, so the identity must **not** be enabled there: stay in `pin`, which is not
affected, because a pin needs the server's private key.

Withdrawing an identity-mode server certificate is done by the CA's CRL when the gateway sets
`mgmt_crl_source`, with no restart (see "Withdrawing a server certificate"). Without a source, said
plainly: revoking the server certificate in the CA inventory does NOT remove its command-plane
access. Withdrawal is then the deny-list above, at the speed of a gateway restart (which disconnects
the node's agents, and agents without the #5183 fix stay wedged), where replacing a pinned file
under the old pin default took effect within `mgmt_pin_refresh_ms`.

**During a CA re-root.** A clean re-root creates a new root, so the install id in the identity
changes and every agent re-enrolls (see `docs/pki-architecture.md`, "Deliberate clean re-root");
the new gateway leaf has a new key too. If you keep the old and the new CA together in the
management listener's `cacertfile` for the transition, that file is a bundle: a derived identity
is then unresolved, and `identity_over_ca_bundle` refuses an explicit one unless the mode is
`identity` **and** a pin is configured. A gateway restart in that window with mode `identity` and
no explicit identity plus pin refuses to boot. The way out is to stay in (or go back to) `pin`
for the duration, or to set the explicit identity of the **new** CA with mode `identity` and a
pin. After the re-root, update the explicit identity (a stale one is flagged by the boot warning
that it differs from the derived one) and restart only if the node's agents can take the
disconnect, because agents without the #5183 fix stay wedged after a gateway restart.

**What must be set to `pin`.** Bring-your-own certificates, `--no-default-certs` and a server given
its own `--cert`/`--key` carry no identity. Set `{mgmt_peer_auth_mode, pin}` and list their pin; the
shipped configs no longer do it for you.

### Withdrawing a server certificate

The identity admits whatever certificate carries it, for as long as that certificate verifies. When
the install CA withdraws a server certificate (a re-issue supersedes the previous serial, and an
operator can revoke one) the gateway has to learn of it, and `{yuzu_gw, mgmt_crl_source}` is how:
the gateway reads the CA's CRL and refuses a listed certificate with `crl_revoked` on every stream
it admits after it loads the new list, including a new stream on a connection the server already
holds open; a stream already in progress is not cut (see "Limits").

**Setting it up.** Point the gateway at the server's public CRL endpoint, over HTTPS:

```erlang
{mgmt_crl_source, {url, "https://server.example.com:8443/api/v1/ca/crl"}}
```

The gateway fetches it every `mgmt_crl_refresh_ms` (5 s by default) and verifies the server's
HTTPS certificate against the management listener's `cacertfile`. If port 8443 presents a
certificate that the install CA did **not** issue (a bring-your-own dashboard certificate), the
fetch fails `fetch_tls` and every stream is refused `revocation_unknown`, so name the CA that
issued it: `{url, Url, #{cacertfile => "/path/ca.pem"}}`. The **host in the URL must also be one of
the names on that certificate** (`--cert-san`; the reference compose passes `dns:server`): a host it
does not carry fails exactly like a CA it does not chain to, as `fetch_tls`, so check both. Or give
the gateway the CRL as a file with `{file, "/path/crl.der"}` (DER or PEM, with a `cRLNumber`, and the CA's full base CRL: not a delta, not a scoped or indirect one):
nothing keeps that file current, so you must (replace it atomically, well inside the CRL's 48-hour
validity, for example hourly), and the file, and any `cacertfile`, must be mounted into the gateway
container. A file left alone is read successfully every tick, so `YuzuGatewayMgmtCrlRefreshStalled`
stays quiet; it goes stale at its `nextUpdate` (`YuzuGatewayMgmtCrlStale` warns) and every stream is
refused `mgmt_crl_grace_s` later. The
reference gateway configuration (`deploy/docker/reference-gateway-sys.config`) sets the URL form;
`sys.config.prod` carries it as a commented example; the Docker, UAT and demo gateway configs, which
run `pin` or a plaintext management listener, set no source by design. A source is read at boot:
applying a change restarts the gateway, which disconnects the node's agents, and agents without the
#5183 fix stay wedged after it, so do it only if they can take that.

**What the gateway accepts.** A CRL is trusted only by its signature, checked against the
certificates in the management listener's `cacertfile` (a matching issuer name or key id is not
enough). It is refused if it is malformed, larger than 16 MiB, signed by another key
(`unverified`), issued under a name other than that of the certificate that verified it
(`issuer_mismatch`), wider than `mgmt_crl_max_validity_s` (`validity_too_long`, decided only after
the signature verifies), dated more than an hour in the future (`future_dated`), or older than the one
already loaded: a new CRL replaces the held one only when its `thisUpdate` is later or its
`cRLNumber` is higher, and never when it is already past its own `nextUpdate` plus
`mgmt_crl_grace_s` while the held one is still believed (`replay` in each case; so is a CRL with the
same number and time as the held one but a different revoked set, which the server never publishes:
it numbers each publish one higher under a table lock). A CRL whose `nextUpdate` is not after its
`thisUpdate`, or that lists a serial that is negative or longer than 20 octets, or that does not
decode, is refused as `malformed`. A CRL that decodes but is not the issuer's complete list (a delta
CRL, or one with an `issuingDistributionPoint`, a `certificateIssuer` entry or a `removeFromCRL`
reason) and one with an extension the gateway does not understand that the CA marked critical is
refused `unsupported`: well formed, and refused by policy (`malformed` is kept for input that does not
decode, so a corrupt file and a policy refusal can be told apart). The Yuzu server
publishes none of these. A base CRL from a CA that also publishes deltas (`freshestCRL`) is accepted as the
complete list as of its `thisUpdate`; the gateway never fetches or applies deltas. A loaded CRL covers
a peer only if the peer's certificate verifies under a key that signed the CRL: a different root with
the same subject name gets `revocation_unknown`, not the other root's revocations. A CA whose key is
not RSA, EC or EdDSA (an RSA-PSS key, for example) cannot be bound and its CRL is refused `unverified`. A refused CRL never
evicts the loaded one. The high-water mark lives in the gateway process: the watcher keeps it across
its own restart, but a gateway process that starts afresh has nothing held and accepts the first
validly signed CRL it is given (see "Limits"). Each refusal is counted on
`yuzu_gw_mgmt_crl_rejected_total{reason}` and logged when the reason changes.

**Rejected bytes are remembered.** When the bytes alone (with the verification certificates) decide a
refusal (`malformed`, `unsupported`, `unverified`, `issuer_mismatch`, `validity_too_long`), the gateway keeps a hash of the bytes and of the certificates and does not
decode and verify the same bytes again on every refresh: it does so again only when the bytes or the
certificates change, the `mgmt_crl_max_validity_s` in force changes, an hour passes (the memory lasts
one hour, so a refusal pinned by a transient fault is looked at again and a persistent one is
repeated hourly), or another CRL is accepted. A remembered refusal is **reported
exactly as a fresh one**: the state gauges say the latest attempt obtained nothing usable, so
`yuzu_gw_mgmt_crl_last_success_timestamp_seconds` does not advance and
`YuzuGatewayMgmtCrlRefreshStalled` and `YuzuGatewayMgmtCrlNotLoaded` still fire. What changes is the
counter: `yuzu_gw_mgmt_crl_rejected_total` counts such a refusal **once per distinct rejection in a
row, repeated hourly while it persists, not once per refresh**, so a steady non-zero `rate()` is no
longer the signature of a file refused on every tick; read the gauges, the log (which names each
change of reason and repeats an hour later) and `increase()` over a window longer than an hour. The
memory saves the decode and verify, not the download: the body is still fetched in full on every
refresh (the server sets no `ETag` on the CRL, so there is no 304). The memory has one slot: a source that alternates two different refused bodies (G, X, G, X) is decoded and counted on every refresh, and a good CRL between two refusals of the same bytes ends the memory, so the same bytes are then counted again. `future_dated` (it
clears when the clock catches up), `replay` (it depends on the CRL held and on how stale it is: a
CRL refused as `replay` while the held one is believed is taken once the held one is itself stale)
and the fetch failures are never remembered and are counted on every attempt, and so is `too_large`
in practice: an oversized body is cut off by the fetch before there is anything to hash. No shipped
alert rates on this counter.

**What it does to each stream.** Once a source is set, **every** admitted peer is checked, in every
mode including `pin`, after admission and the deny-list. Three more reasons join the closed set
on `yuzu_gw_mgmt_auth_rejected_total{reason}`:

| Reason | The gateway has | Meaning |
|---|---|---|
| `revocation_unknown` | no CRL for the peer's issuer | none has loaded yet, or the peer's certificate was issued by a CA other than the one the loaded CRL covers (a different name, or the same name under a different key: the CRL covers only peers the key that signed it issued). Every stream is refused until a CRL loads |
| `revocation_stale` | a CRL past `nextUpdate` plus `mgmt_crl_grace_s` | the CRL is no longer being refreshed. Every stream is refused |
| `crl_revoked` | a current CRL that lists the peer's serial | the certificate was withdrawn |

An unreadable peer certificate is refused `bad_peer_cert`. The server publishes a CRL valid for 48
hours and its elected leader republishes when under 24 hours remain, so with the default 24 hour
grace a healthy gateway never sees a stale one. `YuzuGatewayMgmtCrlStale` warns when the loaded CRL
passes its `nextUpdate`, which is `mgmt_crl_grace_s` before refusals start (24 hours by default);
`YuzuGatewayMgmtCrlRefreshStalled` warns when a held CRL has not been refreshed for 30 minutes;
`YuzuGatewayMgmtCrlNotLoaded` pages when a source is set and no CRL has loaded for 10 minutes.

**Renewing the server certificate.** The server's one automatic re-issue (the upgrade that adds the
identity) revokes the old serial as `superseded` and publishes the CRL at once, so the first replica
to restart is enough for the gateway to learn of it within a refresh interval. A replica that has not
restarted yet still presents the old certificate. In `identity` mode that certificate carries no
identity and is refused `no_uri_san` (as it was before this change); where a configured pin admits
it (`pin`, or `identity_or_pin` with a pin listed) it is refused `crl_revoked` from the next fetch. Either way only that replica's
commands fail, and `YuzuGatewayMgmtIdentityOutage` stays quiet while another replica is admitted
(the warning `YuzuGatewayMgmtAuthRejected` fires): restart every server replica back to back. Do not
revoke a server serial by hand while a replica still uses it.

**A server certificate revoked by hand.** The server does not re-certify a key that was revoked for
any reason other than the automatic `superseded`, so a restart does not fix it: every command then
fails `crl_revoked` and `YuzuGatewayMgmtIdentityOutage` pages. Re-key the default certificate set
(rename `default-marker.json` aside; every default leaf gets a new key, so update any gateway
`mgmt_peer_pins` at the same time) and restart every server replica; see
[Upgrading](upgrading.md), "already revoked".

**Limits.**

- **Latency.** A gateway between a server's publish and its next fetch (up to `mgmt_crl_refresh_ms`,
  plus the time the loads around it take: the next wait starts after a load ends)
  still admits the withdrawn certificate. A server that cannot publish (no elected leader, or no
  access to the CA key) leaves the gateway on the held CRL, which keeps being believed until its
  `nextUpdate` plus the grace.
- **Streams in progress.** The check runs when a management stream is admitted, so every new stream
  is refused once the CRL lists the certificate, even on a connection the server already holds open.
  A stream already running when the certificate is withdrawn (a `SendCommand` in flight) is not cut
  and runs to its end.
- **Replace rule and restart.** A CRL replaces the held one when its `thisUpdate` is later OR its
  `cRLNumber` is higher, so a server whose database was restored from a backup (a lower number but a
  fresh `thisUpdate`, and a smaller revoked set) is accepted even without a restart. A gateway process
  that starts afresh has forgotten the CRL it held. Until it fetches again it
  refuses every stream; if the source then serves an older validly signed CRL than the one held
  before, the gateway accepts it, and a withdrawal published after that CRL is not enforced until the
  next one arrives, for at most that CRL's `nextUpdate` plus the grace (about three days at the
  server's 48-hour validity). Fetching is over verified TLS, so this needs the server (or a restored
  server database), or a holder of a certificate for the server's HTTPS name, to serve the old CRL.
- **Clocks.** A server whose clock is more than an hour ahead publishes CRLs the gateway refuses
  `future_dated` (the held CRL stays, and new revocations do not land). One whose clock is days
  behind publishes CRLs that are already stale; the gateway does not let them replace a CRL still in
  force, so the revocations such a CRL carries (including a server re-issue) do not land either, and
  the held CRL is believed until its own `nextUpdate` plus the grace. The log names both CRLs'
  numbers and times when it refuses one. Fix the server's clock, then restart a server replica that
  has the correct clock (a restart republishes the CRL at startup); see `docs/pki-architecture.md`,
  "CRL dated in the future" (added with the CRL future-dated alert change).
- **Size.** A CRL larger than 16 MiB (about 470,000 revoked certificates of the server's 36 bytes
  each, which never leave the list; at most about 840,000 of the smallest possible 20-byte entries) is
  refused `too_large` on every fetch; the held one keeps being believed until its
  `nextUpdate` plus the grace, then every stream is refused. There is no separate cap on the entry
  count: the byte bound limits it. The gateway logs a WARNING once a fetched CRL passes 12 MiB (75
  percent of the bound), at most once an hour, saying how large it is; there is no metric for it, so
  watch the log, and plan a raise of the bound before it is crossed.
- **Parse cost near the bound.** The OTP decoder holds the whole decoded list, so parsing a CRL near
  16 MiB costs the watcher process **about 1.1 GiB of transient memory (1,111 to 1,153 MiB measured; plan for 1.2 GiB) and 2 to 2.5 seconds**
  (measured on OTP 28.5.0.1: 465,916 server-shaped entries, 16.00 MiB, 1.9 s and a 1,153 MiB peak;
  755,405 smallest entries, 15.82 MiB, 2.5 s and a 1,111 MiB peak), after which the loaded CRL is about 21 to 24 MiB per copy and **two copies stay resident** (the watcher's state and `persistent_term`), about 45 to 50 MiB. The garbage of the parse is collected as soon as it returns. A
  container or VM memory limit below that kills the gateway when a CRL of that size arrives, so size
  it for the CRL you can reach, not for the CRL you have: about 2.5 KB per entry at the server's entry
  size is the planning figure. The memory shedder (`yuzu_gw_memory_shedder`, described with the `memory_shedding` keys) counts `erlang:memory(total)`
  against the cgroup limit, so on a limit below about 1.6 GiB (its default high-water mark is 0.75 of
  the limit) a near-bound parse suspends the agent listeners and turns `/readyz` not-ready **before** an
  out-of-memory kill; where the limit is below the peak the VM is killed, and because the boot load
  parses synchronously it is killed again on every restart. The decode happens **before** the signature is verified (the verifier
  decodes the CRL itself and no cheaper check exists), so unsigned bytes of that size cost the same;
  it is paid in the watcher, never on the stream path, and once per distinct bytes (a CRL identical
  to the held one, and bytes already refused, are not parsed again for an hour). Not saved: a source
  serving different bytes every refresh is parsed every refresh, and so are **identical** bytes that
  are never remembered, a validly signed CRL refused `future_dated` or `replay` (each costs the full
  decode, about 2 s at the bound, on every tick for as long as it is served). A refused body is also
  still **downloaded in full** on every refresh: the memory saves CPU, not bandwidth.
- **Trust.** The gateway believes the validity the CRL states, up to `mgmt_crl_max_validity_s`. The
  shipped reference config sets it to 8 days, so a validly signed CRL wider than that (only the CA's
  signing key can make one) is refused `validity_too_long`; where the key is **not set** (the code
  default, and `sys.config.prod` until you add it) a CRL with a far-future `nextUpdate` keeps being
  believed, and keeps `YuzuGatewayMgmtCrlStale` quiet, until that date. Even with the bound, a CRL
  of the full allowed width is believed for that long plus the grace. A holder of the install CA key can mint a certificate and a CRL that omits it. The
  revocation is by serial, not by key: a re-issue over the same key is not blocked by the old
  serial's entry.
- **Network.** The gateway needs an outbound path to the server's HTTPS port (a flow that did not
  exist before), and a server that has published a CRL when the gateway starts: the boot waits up to
  5.5 seconds for the first one (and up to 2 more for reading the CA files), so an unreachable server
  delays the agent listener by that long.
- **Evidence.** The gateway has no audit store. A refusal is evidenced by the counters
  (`yuzu_gw_mgmt_auth_rejected_total{reason}`, `yuzu_gw_mgmt_crl_rejected_total{reason}`), the gauges
  and the rate-limited WARN log, which names the reason and not the certificate (no serial or
  fingerprint is logged, by design).
- **Not exercised end to end.** The reference configuration's live source has not been run against
  the real stack: `scripts/integration-test.sh` sets none, and no Common Test case covers the CRL.
  The unit, watcher and configuration tests are the evidence.
- **A source or `cacertfile` that blocks.** A `{file, Path}` source, or a `cacertfile`, on a dead
  mount or a FIFO blocks the read; the watcher waits a bounded time, then fails that attempt, and
  does not start another read of the same file until the blocked one returns (a blocked file read
  cannot be cancelled, and each pins an operating-system thread, so retrying every tick would exhaust
  the VM's file threads). The CRL is not refreshed meanwhile; `YuzuGatewayMgmtCrlRefreshStalled`
  warns, and every stream is refused at `nextUpdate` plus the grace. The watcher resumes by itself
  when the blocked read returns (the mount answers, or something opens a FIFO for writing), and a
  read that was only slow and did finish is used; the gateway logs that it is not starting another
  read while one is blocked. If the read never returns, only a gateway restart (which disconnects
  its agents; agents without the #5183 fix stay wedged) frees the thread.
- **Off switch.** With no `mgmt_crl_source` the gateway reads no CRL, and removing the setting (or
  rolling back to a release that predates it) silently turns this check off. The boot logs a WARN
  when a source is absent under `identity` or `identity_or_pin`; a later release will refuse to boot
  there.

**Metrics.** `yuzu_gw_mgmt_crl_enforced`, `_loaded`, `_number`, `_next_update_timestamp_seconds`,
`_last_success_timestamp_seconds` and `_revoked_entries` describe the held CRL; `yuzu_gw_mgmt_crl_rejected_total{reason}` counts refused
ones (see [metrics.md](metrics.md)). None of them is part of any readiness probe: a gateway that
cannot reach the CRL must not be taken out of rotation by it.

### Certificate rotation and expiry

**What the gateway watches.** The management-pin watcher (`yuzu_gw_mgmt_pins`)
checks every certificate file the gateway is configured with every
`mgmt_pin_refresh_ms` (default 5 s). It reads every file on every check and
parses it again only when its bytes changed (a SHA-256 of the contents is
compared). The modification time and size are not enough: a new certificate
with a key of the same type usually has exactly the same size, and `cp -p`,
`rsync -a` or `tar -p` keep the old modification time, so a check on those
alone would keep the old key. Certificate files are a few kilobytes, so this
costs one small read per file per interval, on the watcher's own timer; no
management call ever touches the file system. The files,
and the `role` and `name` labels they are reported under:

| `role` | File | `name` |
|---|---|---|
| `listener` | `tls.certfile` of a `grpc_listeners` entry | the listener's `name` |
| `listener_ca` | `tls.cacertfile` of the same entry | the listener's `name` |
| `upstream_client` | `certfile` of an `upstream_client` channel endpoint | the channel name |
| `upstream_ca` | `cacertfile` of the same endpoint | the channel name |
| `mgmt_peer_pin` | the `Path` of a `{cert_file, Path}` entry of `mgmt_peer_pins` (the **server's** certificate) | the file name |

Inline certificates (`cert`, `cacerts`) are not files and are not reported.

**Metrics.** `yuzu_gw_cert_expiry_timestamp_seconds{role,name}` is the
certificate's `notAfter` in Unix seconds (for a file holding several
certificates, the earliest). `yuzu_gw_cert_file_readable{role,name}` is 1 while
the latest read of the file parsed as PEM certificates and 0 when the stat, the
read or the parse failed. When a file becomes unreadable the expiry gauge keeps
the last value read from it, so an expiring certificate keeps alerting; a file
that was never readable has no expiry series. A certificate whose `notAfter`
the gateway cannot parse (a time form RFC 5280 does not allow) is still a
certificate: the file reads 1, a management pin still pins its key, and the
expiry series is removed (expiry unknown) with one warning in the log; check
that certificate's expiry by hand. Two certificates under one
`role` and `name` (two endpoints of one channel with different files) are
reported as one series: the earliest `notAfter`, and readable only if both are.
`yuzu_gw_mgmt_pin_rotated_timestamp_seconds` is the Unix time at which the
watcher last published a **different** key for a `{cert_file, Path}` pin. It is
0 until the first such change in the gateway process; reading the file at start,
or a rewrite of the same key, does not set it.

**A management pin file that cannot be read.** Once a `{cert_file, Path}` pin has
been read, the gateway keeps the key it read if a later read fails (the file is
missing, unreadable, not a PEM certificate, or caught half-written): the last
known good key, with no time limit. Commands keep flowing,
`yuzu_gw_cert_file_readable{role="mgmt_peer_pin"}` reads 0, the log says `the
key last read from it stays pinned and is still admitted`, and
`YuzuGatewayMgmtPinUnresolved` fires after 2 minutes. Fix the file: until it is
readable again the gateway cannot pick up the server's next rotation, which it
would then refuse.

**Deleting, emptying or corrupting the pin file does not revoke the pinned
key.** The gateway keeps admitting the key it last read. To revoke a key, do one
of these:

- Replace the file with the new certificate. The gateway pins the new key within
  one `mgmt_pin_refresh_ms` and refuses the old one from then on.
- Remove the entry from `mgmt_peer_pins` and restart the gateway, only if its
  agents can take the disconnect: a restart disconnects every agent on the node,
  and agents without the #5183 fix stay wedged after it. Prefer replacing the
  file unless the entry itself must go.

Withdrawal that does not depend on a file is the serial deny-list `mgmt_peer_denied`
(#6016, see [Authorizing the server by its identity](#authorizing-the-server-by-its-identity)):
it refuses that certificate in every mode, and is read at boot.

Last known good never admits a key that was not pinned: any other certificate
is refused `pin_mismatch`, as before. A pin file that has never been readable
since the gateway started pins nothing (fail closed): every management stream
is refused `no_pins_resolved` unless another pin admits the server.

**A server key renewal in the identity modes (#6016).** In `identity` and `identity_or_pin`
the gateway recognises the server by the URI SAN in its certificate, not by its key, so a
renewed server key that keeps the identity needs no change on the gateway when no pin is
configured (a pin kept in `identity` mode must follow the renewal), and produces no
`pin_mismatch` window: the renewed leaf is admitted as soon as the server presents it. In
`identity_or_pin` the identity admits the renewed key whatever the pin says, so this holds there
too (the pin's refusal is not reported, because the identity admits). In `identity` with a pin
still configured, the pin must also match, so a renewed key is refused `pin_mismatch` until the
pin follows, exactly as in `pin` mode; drop the pins to get a renewal with no gateway action. A same-key re-issue, which is what
the server's in-place upgrade does to add the identity, keeps existing pins valid in every mode.

**A routine rotation of the server's certificate in `pin` mode (and for the pin half of
`identity_or_pin`).** When the server replaces its
leaf at the pinned path, the gateway pins the new key at its next refresh. In
the window between the two (at most one `mgmt_pin_refresh_ms`, 5 s by default)
the server's management streams carry the new key while the gateway still pins
the old one, and they are refused `pin_mismatch`. **The server does not retry
these**: each command it forwards to this gateway in that window fails
terminally as `gateway_unauthenticated`, is counted in the server's
`yuzu_server_gateway_forward_total{status="unauthenticated"}` and shows as a
failed command. Commands sent after the refresh go through, and nothing needs to
be done about the gateway. If a failed command matters, run it again. The gateway's
own `YuzuGatewayMgmtPinMismatch` is suppressed through the rotation (below), but the
**server's** `YuzuGatewayForwardUnauthenticated` (`increase(yuzu_server_gateway_forward_total{status="unauthenticated"}[1h]) > 0`)
counts those failed commands and fires for up to an hour after a rotation that had a
command in flight. A routine rotation can therefore still raise that warning; it
needs no action beyond re-running the failed commands, and #5988 (the server retries
once after UNAUTHENTICATED) removes the cause. To make
the window empty, pre-stage the new key as a second pin (`{spki_sha256, Hex}` of
the new certificate) before the server rotates, and remove it after. Each change
to `mgmt_peer_pins` applies only at a gateway restart, which disconnects every
agent on the node (agents without the #5183 fix stay wedged after it), so weigh
that against re-running the few commands a rotation drops.

**Alerts** (groups `yuzu-gateway` and `yuzu-tls` of
`docs/prometheus/yuzu-alerts.yml`; scrape the gateway; `YuzuServerIdentityUriAbsent` is in the
server's `yuzu-pki` group). Each fires only when
someone has something to do:

| Alert | Fires when | What to do |
|---|---|---|
| `YuzuGatewayMgmtAuthRejected` (warning) | a management peer was refused for any reason **other than** `pin_mismatch`, in the last hour | `missing_server_auth_eku`, `bad_peer_cert`: a holder of an install-CA certificate that is not the server reached `:50063`, or the server's leaf lacks the serverAuth usage; investigate the source, fix the server certificate. `no_pins_resolved`, `no_pins_configured`, `bad_pin_config`: the pins admit nobody and every forwarded command fails; restore the pinned file or correct `mgmt_peer_pins`. `no_uri_san`: the peer's certificate carries no server identity URI; read `yuzu_server_identity_uri_present` on the server. `0`: the in-place re-issue was skipped or failed (see `YuzuServerIdentityUriAbsent`; fix the cause, then restart the server so it re-issues). `1`: the certificate the server presents to the gateway is not `default-server.pem` (a server run with its own `--cert`/`--key`; the gauge describes the built-in file): set `{mgmt_peer_auth_mode, pin}` with that certificate's pin. Absent: either the server runs a release that does not mint the identity, or is not being scraped (upgrade the server first, it must re-issue its certificate; THEN restart the gateway only if it is not already on the shipped `identity` config and only if its agents can take the disconnect, because agents without the #5183 fix stay wedged; a gateway already on `identity` needs only the server upgrade and restart), or no surface uses the built-in certificates (own certificates: set `pin`). Do not put a gateway in `identity` until the server is upgraded and the gauge reads `1`; a gateway already in `identity` that refuses with `no_uri_san` needs the server to re-issue, or your server certificate's pin added with `identity_or_pin` set until it does (with no pin, `identity_or_pin` is still identity-only). This setting is read at boot, so applying it restarts the gateway and disconnects its agents (see "Rolling it out"; restart only if they can take it, because agents without the #5183 fix stay wedged). In `identity_or_pin` with pins configured this reason is not reported: a peer that fails both paths shows as `pin_mismatch` or `no_pins_resolved`. `identity_mismatch` (with pins configured in `identity_or_pin` it shows as `pin_mismatch`): the certificate names another install or another role (a certificate of a different CA, or an agent-style URI): treat it as a security incident unless the server was just re-keyed under another CA. `identity_unresolved`: this gateway could not work out the install identity (its management listener's `cacertfile` is a bundle, or is empty, unreadable or half-written): set `mgmt_peer_identity` (over such a file it also needs mode `identity` with a pin). It is reported as itself in `identity_or_pin` too, when the pin does not admit the peer. `mgmt_peer_identity` is read at boot, so applying it restarts the gateway and disconnects its agents (restart only if they can take it, because agents without the #5183 fix stay wedged). `revoked`: the peer presented a certificate whose serial is in `mgmt_peer_denied`: either the server is still using a withdrawn certificate (re-key it) or a holder of that certificate is connecting. Editing `mgmt_peer_denied` is read at boot, so applying it restarts the gateway and disconnects its agents (restart only if they can take it, because agents without the #5183 fix stay wedged). `crl_revoked`: the CA's CRL lists the peer's serial: the server is presenting a certificate the CA withdrew (a replica that has not restarted since a re-issue; see "Withdrawing a server certificate" for the renewal and the by-hand revoke recovery), or a holder of that certificate is connecting. `revocation_unknown` or `revocation_stale`: this gateway cannot vouch for the CRL (none loaded, or past `nextUpdate` plus `mgmt_crl_grace_s`); see `YuzuGatewayMgmtCrlNotLoaded` and `YuzuGatewayMgmtCrlStale`. `mgmt_crl_source` is read at boot, so applying it restarts the gateway (restart only if its agents can take it, because agents without the #5183 fix stay wedged). `internal_error`: collect the log, report it. A rotation does not produce these, except `crl_revoked` from a server replica still presenting a superseded certificate, and `identity_unresolved` in `identity_or_pin` with an unresolved identity (a rotation then shows as that configuration defect, not as `pin_mismatch`). |
| `YuzuGatewayMgmtIdentityOutage` (critical, 1 m) | `no_uri_san`, `identity_mismatch`, `revocation_unknown`, `revocation_stale` or `crl_revoked` rejections **and no admission by any method** (`yuzu_gw_mgmt_auth_admitted_total`) on the same gateway in the same five minutes, so a refusal amid normal traffic does not page | Commands to this gateway's agents are failing (`gateway_unauthenticated`, no server retry). It fires together with `YuzuGatewayMgmtAuthRejected` for the same cause. Under the shipped `identity` config: a server with no identity in its certificate (read `yuzu_server_identity_uri_present`: 0 means the re-issue failed, so fix the cause per `YuzuServerIdentityUriAbsent` and restart the server, which needs no gateway restart; absent means an old server binary or an unscraped server: upgrade the server first), or a server with its own certificates: set `{mgmt_peer_auth_mode, pin}` with that certificate's pin (read at boot: it applies when the gateway is restarted, which disconnects the node's agents; do it only if they can take the disconnect, because agents without the #5183 fix stay wedged). `identity_mismatch` is a security incident unless the server was just re-keyed under another CA. In `identity_or_pin` with pins configured these reasons are reported as `pin_mismatch` and raise `YuzuGatewayMgmtPinMismatch` instead. |
| `YuzuGatewayMgmtCrlNotLoaded` (critical, 10 m) | `yuzu_gw_mgmt_crl_enforced == 1` and `yuzu_gw_mgmt_crl_loaded == 0` for ten minutes: a CRL source is set and no CRL has verified, so every stream is refused `revocation_unknown` (the ten minutes absorb a server that is still starting) | Read the gateway log's `mgmt_crl_source:` lines and `yuzu_gw_mgmt_crl_rejected_total{reason}`. `fetch_tls`: the TLS to the server's 8443 failed, because its certificate is not issued by the CA the gateway verifies it with (name the issuing CA in the three-element `mgmt_crl_source`, or use `{file, Path}`) **or** the host in the URL is not one of that certificate's names (`--cert-san`). `fetch_connect`: unreachable. `fetch_timeout`: no answer in time. `fetch_status`: a status other than 200 (503 is "CRL not yet published": the server is still starting or its CA is unavailable). `malformed`, `too_large`: the bytes are not a usable CRL. `unsupported`: a well-formed one the gateway refuses by policy (not the issuer's complete base list: a delta, a scoped or indirect CRL, or one with an extension the gateway cannot process; the Yuzu server publishes none of these). `validity_too_long`: a CRL wider than `mgmt_crl_max_validity_s`. `unverified`, `issuer_mismatch`: the CRL was not signed by the CA the management listener trusts, or by a CA whose key type the gateway cannot bind (RSA, EC and EdDSA are supported). `future_dated`: dated more than an hour ahead of this gateway's clock (check the clock here and on the server; after fixing the server's clock restart a server replica that has the correct clock, see `docs/pki-architecture.md`, "CRL dated in the future", added with the CRL future-dated alert change). `file_unreadable`: a `{file, Path}` source or a `cacertfile` cannot be read. A CRL refused because of its bytes (`malformed`, `unsupported`, `unverified`, `issuer_mismatch`, `validity_too_long`) is counted on `yuzu_gw_mgmt_crl_rejected_total` once in a row and again once an hour, not once per refresh: read its value or `increase()` over a long window, not its rate. |
| `YuzuGatewayMgmtCrlStale` (warning, 5 m) | the loaded CRL is past its `nextUpdate` (`time() > yuzu_gw_mgmt_crl_next_update_timestamp_seconds`) | The gateway still admits until `nextUpdate` plus `mgmt_crl_grace_s` (24 h by default). Find why the CRL is not refreshing (the server's leader stopped publishing, or this gateway cannot fetch it) and restore it before the grace ends. A CRL refused because of its bytes (`malformed`, `unsupported`, `unverified`, `issuer_mismatch`, `validity_too_long`) is counted on `yuzu_gw_mgmt_crl_rejected_total` once in a row and again once an hour, not once per refresh: read its value or `increase()` over a long window, not its rate. |
| `YuzuGatewayMgmtCrlRefreshStalled` (warning, 10 m) | a CRL is held but `yuzu_gw_mgmt_crl_last_success_timestamp_seconds` is more than 30 minutes old: the watcher is stuck or every fetch is failing behind a still-valid CRL | A revocation published now will not reach this gateway, and nothing else alerts until `nextUpdate` (up to 48 h). Read `yuzu_gw_mgmt_crl_rejected_total{reason}` and the `mgmt_crl_source:` log lines; a stuck `{file, Path}` source or `cacertfile` shows as `file_unreadable`, and only a wedged watcher process shows nothing new at all. The rule compares the Prometheus clock with the gateway's, so keep both on NTP (`YuzuGatewayMgmtCrlStale` has the same dependency). Raise the 1800 in the rule if you raised `mgmt_crl_refresh_ms` above 15 minutes. A CRL refused because of its bytes (`malformed`, `unsupported`, `unverified`, `issuer_mismatch`, `validity_too_long`) is counted on `yuzu_gw_mgmt_crl_rejected_total` once in a row and again once an hour, not once per refresh: read its value or `increase()` over a long window, not its rate. |
| `YuzuGatewayMgmtPinMismatch` (critical) | `pin_mismatch` rejections that no pin rotation on this gateway explains: rejections are read one minute late and ignored for 4 minutes after `yuzu_gw_mgmt_pin_rotated_timestamp_seconds` moves (the server's `YuzuGatewayForwardUnauthenticated` is not suppressed, see above) | Commands to this gateway's agents are failing. If the server's certificate changed, update the pinned file (picked up within one interval). If it did not change, someone is presenting another serverAuth certificate (for example the gateway's own key) to the command plane: treat it as a security incident. In `identity_or_pin` the peer also failed the identity check (a pin reason is only reported when both paths fail): check `yuzu_server_identity_uri_present` on the server before changing a pin. |
| `YuzuServerIdentityUriAbsent` (warning, 15 m; a **server** alert, group `yuzu-pki`) | `yuzu_server_identity_uri_present == 0`: the built-in `default-server.pem` lacks the URI SAN `yuzu://<install>/server`, because the in-place re-issue was skipped or failed. The gauge is set whenever ANY surface (for example the HTTPS listener) runs on the built-in certificates, and is absent, not 0, only when none does; it describes the file, so it can read 1 while the gRPC/gateway-command certificate (`--cert`/`--key`) carries no identity. An installation whose surfaces all use its own certificates never fires it | The server log says why on every boot: the server key was withdrawn (re-key the set, which also changes the key every gateway `mgmt_peer_pins` entry refers to), the certificate directory is read-only, the CA key is not in it, or the CA inventory is unreachable. A gateway in `pin`, or in `identity_or_pin` with a pin listed, still admits the server by its pin, so nothing is failing; a gateway in `identity` (what the shipped configs set) refuses it (`no_uri_san`). Do not put a gateway in `identity` until the server is upgraded and this reads 1 on every server replica and real command traffic has been admitted by identity (see "Rolling it out"; the gauge describes the file, not the certificate the server presents). A gateway already in `identity` that refuses with `no_uri_san` needs the server to re-issue (fix the cause above, then restart the server), or your server certificate's pin added with `identity_or_pin` set until it does (with no pin, `identity_or_pin` is still identity-only; the mode is read at boot, so applying it restarts the gateway: only if its agents can take the disconnect, because agents without the #5183 fix stay wedged). |
| `YuzuGatewayMgmtPinUnresolved` (warning, 2 m) | a configured pin has never resolved, or a pin file's latest read failed (`yuzu_gw_cert_file_readable{role="mgmt_peer_pin"} == 0`) | In `identity_or_pin` and `identity` this fires even while the identity is admitting the traffic: the pin is the fallback, and it is better to learn it is dead now. Correct the fingerprint, or put the server's current certificate back in the pinned file (owner, mode, contents). The fix is picked up within one interval. The key last read stays pinned meanwhile: deleting or damaging the file does not revoke it (see above). |
| `YuzuGatewayCertificateFileUnreadable` (warning, 10 m) | a listener or upstream certificate file cannot be read or parsed | Restore it before the gateway restarts or redials: until then it keeps the certificate it loaded, but anything that reads the file again fails. |
| `YuzuGatewayCertificateExpiringSoon` (warning, 1 h) | a configured certificate expires in 7 to 30 days | Schedule the renewal. |
| `YuzuGatewayCertificateExpiryImminent` (critical, 10 m) | it expires in 1 to 7 days | Renew it today. |

`YuzuGatewayMgmtIdentityOutage` and `YuzuGatewayMgmtAuthRejected` fire together for the same cause, and
this repository ships no Alertmanager inhibit rule. To page once, add one on the operator side (both
alerts carry `job`, `instance` and `reason`):

```yaml
inhibit_rules:
  - source_matchers: [alertname="YuzuGatewayMgmtIdentityOutage"]
    target_matchers: [alertname="YuzuGatewayMgmtAuthRejected"]
    equal: [job, instance, reason]
```
| `YuzuGatewayCertificateExpiryCritical` (critical, 5 m) | it expires in under 24 hours, or has expired | Renew it now. |

The three expiry bands do not overlap, so one renewal pages once at a time. For
`mgmt_peer_pin` the certificate is the server's: renew it on the server, and the
gateway pins the new key on its own. Renewing the gateway's own leaf
(`listener`, `upstream_client`) over a **new key** needs the server's gateway
peer pin updated first: see "Rotation" in [Gateway upstream peer
authorization](server-admin.md#gateway-upstream-peer-authorization).

**Limits.** The rotation suppression assumes the scrape interval plus
`mgmt_pin_refresh_ms` is at most one minute; with a longer refresh interval the
refused window is longer and a rotation can fire `YuzuGatewayMgmtPinMismatch`.
The rotation timestamp lives in the gateway process and starts at 0: a gateway
that starts after the server rotated reads the new key at start and records no
rotation, which is correct because it never refuses the new key. The `notAfter` comes from the
file, not from the certificate a listener or connection loaded: after replacing a
file, the new date is reported within one interval even if a long-lived
connection still presents the old certificate.

### Client addresses behind a proxy

The server records the address of the agent that registered (`source_ip` in audit rows,
`gateway_observed_peer` on the wire). The gateway decides that address itself, per call,
from the listener's `origin` option. Whatever an agent puts in
`RegisterRequest.gateway_observed_peer` is discarded and replaced by the gateway's value:
a bare IP address (no port, no brackets), or empty, which means "no observation".

A gateway behind a load balancer or a router sees the balancer as its TCP peer. The
address of the agent behind it arrives as a claim: a PROXY protocol header, or an
`x-forwarded-for` header. A claim is believable only when the proxy made it, so the
decision is made by **who connected, never by whether the claim matches** the connection:

| `origin` | The address is | Use when |
|---|---|---|
| `#{mode => transport}` (default) | The TCP peer. A PROXY header or `x-forwarded-for` a client sends is ignored. | Agents connect to the gateway directly. |
| `#{mode => proxy_protocol, sources => [...]}` | The address in the PROXY protocol header, if the TCP peer is one of `sources`. | An F5 (iRule) or HAProxy (`send-proxy-v2`) passes the TCP stream through. |
| `#{mode => forwarded_for, sources => [...], trusted_hops => N}` | The `x-forwarded-for` entry `trusted_hops` places from the right (0 = the last entry, the one the nearest proxy appended), if the TCP peer is one of `sources`. Entries further left are never examined. `trusted_hops` is an integer from 0 to 31. | A router terminates TLS and forwards HTTP/2 to the gateway. |

What the server is told, by who connected:

| The call came from | `gateway_observed_peer` | Counter | Server audit |
|---|---|---|---|
| A listener in `transport` mode | The TCP peer | none | `source_ip` = the TCP peer, no flag. **Behind a proxy you have not configured this is the proxy's address, and nothing flags it.** |
| A configured proxy, usable claim | The claimed address | none | `source_ip` = the claimed address |
| A configured proxy, claim missing or unusable (`no_claim`, `bad_claim`) | **Empty: no observation** | `origin_ignored{reason="no_claim"\|"bad_claim"}` | `source_ip` = the gateway node's address, `origin_observed=false` |
| A peer that is not one of the `sources` (`untrusted_source`) | The TCP peer (what that client really is) | `origin_ignored{reason="untrusted_source"}` | `source_ip` = the TCP peer |

An unusable claim from a proxy you trust is therefore never turned into the proxy's own
address: the gateway says "not observed" and the server's audit row carries
`origin_observed=false` beside the fallback `source_ip`, so a rise of `no_claim` /
`bad_claim` is both a counter you can alert on and a visible flag in the audit trail. A
claim from a TCP peer that is **not** a source is **ignored, not refused**: the call is
served and attributed to that peer. Behind NAT, an F5 or a router the claim and the
connection legitimately differ, so refusing a mismatch would turn a configuration slip
into an outage; the TCP peer is what a client that reached the listener directly, and sent
the claim itself, really is. Addresses are attributed without a port, and IPv4-mapped IPv6
addresses are folded to IPv4 (including a source network written that way, such as
`{{0,0,0,0,0,16#ffff,16#0a00,0}, 104}` for `10.0.0.0/8`; a mapped network with a prefix
of 96 or less is refused at boot).

The server's audit row records the address (or `origin_observed=false`), not how it was
obtained: it does not distinguish the TCP peer, a proxy-vouched address and a listener left in
`transport` mode behind an unconfigured proxy. A separate, later change will add that.

Version skew: the server cannot tell a gateway that overwrites the field from one that does
not. An older gateway forwards the value the agent sent, so **upgrade every gateway before
you rely on `source_ip`**; until then a forged value passes through that gateway.

```erlang
%% F5 iRule or HAProxy `send-proxy-v2`; v1 and v2 headers are both read.
origin => #{mode => proxy_protocol, sources => [{10,0,0,5}, {{10,1,0,0}, 24}]}

%% A router that terminates TLS and appends the client it saw to x-forwarded-for.
origin => #{mode => forwarded_for, sources => [{10,0,0,5}], trusted_hops => 0}
```

`sources` are the proxies as the gateway's socket sees them: an IP tuple such as
`{10,0,0,5}`, or `{Ip, PrefixLen}` for a network such as `{{10,1,0,0}, 24}`. A proxy mode
with no sources refuses boot, as does an unknown mode or option. Keep `sources` narrow: a
wide network (a `/8`, say) trusts every host in it to vouch for any address.

**`proxy_protocol`.** The header precedes the TLS handshake, so a TLS-passthrough
balancer keeps the TLS session end to end and the **client certificate still reaches the
gateway**. Every connection on the listener must carry the header or it is closed (after a
second), so such a listener serves only the proxy. An F5 health monitor aimed at that port
will fail unless it sends the header: monitor another port (for example the gateway's
health port). A PROXY `LOCAL` command (a health check by the proxy itself) carries no
client: if the connection goes on to make a call, that call counts as `no_claim` and is not
attributed to anyone; a check that only connects opens no stream and is not counted. A PROXY header
with an address family that has no address (`UNSPEC`, a unix socket) counts as
`bad_claim`.

**`forwarded_for`.** The router terminates TLS, so the certificate the gateway sees is the
router's, not the agent's, and the option **cannot be combined with an `auth_fun`**
(boot refuses it: the check would pass on the router's certificate and say nothing about the
agent). Cowboy joins repeated `x-forwarded-for` lines with `, ` in order, so the entry the
nearest proxy added is the last one, whether it sent a new line or extended the client's.
The gateway examines only the entry `trusted_hops` places from the right and ignores
everything to its left, whatever its length, count or bytes: a client cannot spoil the
claim by sending a long or malformed header. The entry is trimmed of spaces and tabs and
must be a bare IP address of at most 64 bytes (no port, no brackets, no leading zeros, no
`1.2.3`). A scoped IPv6 entry such as `fe80::1%eth0` is accepted with the zone dropped (the
Erlang address parser reads it that way), so it is attributed as `fe80::1`; an entry over 64
bytes is `bad_claim` however valid it is. A header with fewer than `trusted_hops + 1` entries, or whose selected entry is
not an IP, is `bad_claim`; no header at all is `no_claim`. In both cases the call has no
observed address (see the table above). With an OpenShift/OKD router, leave the
IngressController's `spec.httpHeaders.forwardedHeaderPolicy` at `Append` (the default) or
`Replace`: either puts the address the router saw last in `x-forwarded-for`, which
`trusted_hops => 0` reads. `IfNone` and `Never` can leave a client-supplied header as the
only entry; do not use them with this option. On OKD 4.21 with the default `Append`, the
real client address was attributed for every agent and a forged `x-forwarded-for` was
ignored. A router that terminates HTTP/2 must also keep each agent on one backend
connection, because [Heartbeat admission](#heartbeat-admission) binds heartbeats to the
connection that opened the session: see the next section.

**Count your proxies.** (The server's own login limiter has a similar setting, `--auth-trusted-proxy-count`, which counts differently: it is the NUMBER of proxies, 1 = the last entry, whereas `trusted_hops` here is 0-based. See [Authentication](authentication.md) "The client key".) `trusted_hops` is the number of trusted proxies between the client
and the gateway, minus one: 0 when one proxy appends the client's address, 1 when two do.
A value **larger** than the real number lets a client choose the entry: behind one proxy,
`trusted_hops => 1` selects the entry to the left of the proxy's, which is whatever the
client put in its own `x-forwarded-for`, so the audit `source_ip` is a forged address. A
value that is **smaller** attributes the call to an address the proxy chain owns (the
outer proxy, say), which is wrong but not forged. Check it with the real path: send a
`Register` that presents an enrollment token from a test host through the proxy with a
client-supplied `x-forwarded-for` header (a made-up address) and confirm that the
`source_ip` of the `enrollment.token_consumed` audit row is the test host's own address and
not the header's. The check needs the enrollment token because the server writes the gateway
origin to the audit log only on that action (an unknown or already-used token writes the same row
with `result=failure`); a `Register` without one leaves nothing to read.

#### Keeping each agent on one backend connection

Behind a router that terminates TLS the gateway's "connection" is the router's
connection to the gateway, not the agent's to the router. Heartbeat admission compares the
connection of an agent's `Heartbeat` calls with the one that opened its `Subscribe`
stream, so the router must give **each client connection its own backend connection and
keep it for as long as the client connection lives**. Then all of an agent's calls arrive
on one backend connection (and, with several gateway replicas, on the one replica that
backend connection is to, which the node-local admission state also needs). A router that
pools backend connections across clients breaks this in both directions: one agent's
calls spread over several connections are rejected as `connection_mismatch`, and calls of
different agents share one, which weakens the separation the check provides.

HAProxy's default `http-reuse safe` did **not** do this in testing (HAProxy 3.2.25 and
the OKD 4.21 router's 2.8, 50 agents, ten minutes or more, zero mismatches): its
documentation says that once a stream has been processed the connection is reserved for
the streams of the same session. `http-reuse never` is the setting that states the
requirement outright, costs nothing for this workload, and is what to use if you want the
configuration to say what it needs. Even `http-reuse always` gave zero mismatches in a
six-minute run, but it exists to share connections between clients and nothing in its
documentation promises otherwise, so do not rely on it. A mismatch counter that stays at 0 only means
something if it can move: a Register on one connection followed by a Heartbeat on another
raised it to 1 in the same rig.

HAProxy as the terminating proxy, re-encrypting to the gateway over HTTP/2. This is the
configuration that was tested; the `defaults` section is part of it, because without
`mode http` HAProxy ignores `option forwardfor` and the `http-request` rule, adds no
`X-Forwarded-For`, and every agent is then attributed to the proxy (`no_claim`):

```
defaults
    mode http
    timeout connect 5s
    timeout client 300s
    timeout server 300s

frontend yuzu_agents
    bind :443 ssl crt /etc/haproxy/agents.pem alpn h2
    http-request del-header X-Forwarded-For   # drop anything the client sent
    option forwardfor                         # add the address HAProxy saw
    default_backend yuzu_gateway

backend yuzu_gateway
    http-reuse never                          # a backend connection belongs to ONE client connection
    balance leastconn                         # chooses the replica when the client connects
    timeout server 300s                       # longer than the agent's 60 s keepalive
    server gw1 10.0.1.11:50051 ssl verify required ca-file /etc/haproxy/yuzu-ca.pem alpn h2
```

`http-reuse never` is HAProxy's setting for connection-bound protocols: the server
connection a session opened stays attached to that session instead of returning to a
pool other sessions draw from. `option forwardfor` adds the client address as its own
`X-Forwarded-For` line after any the client sent; the gateway joins the lines in order and
reads the one `trusted_hops` places from the right, so the client's own claim is never the
one used (deleting it first keeps the header short). `timeout client` belongs in the
`defaults` or `frontend` section and `timeout server` in the backend or `defaults`; the
snippet sets both in `defaults` and repeats `timeout server` in the backend.

What was run. The snippet is the file the acceptance run checked with `haproxy -c` on
HAProxy 3.2.25 (the official container image; rc 0), and 50 agents then ran for ten
minutes or more through a configuration that differs from it only in the listening port
(`:8443`, because the container did not run as root), the backend address (the test
gateway) and a `global` section that sets `maxconn 4096` and logging. `haproxy -c` on
2.8.14 also accepts it without a warning (paths changed for a scratch directory). Without
the `defaults` section HAProxy still accepts the file (`haproxy -c` returns 0) but warns
that the `http-request` rule and `option forwardfor` are ignored because the proxy is not
in HTTP mode, and it adds no header: a `-c` that returns 0 proves the syntax, not that the
configuration does its job, so read its warnings. Not tested: timeouts of 1 hour in `mode
http`, `bind :443` itself, more than one `server` line, and any HAProxy older than 2.8.

*Idle timeouts.* An agent's `Subscribe` stream is long-lived and carries no traffic while
idle, and a router cuts it once its timeout passes. Measured with 50 agents behind
`forwarded_for` (the gateway's connected and disconnected counters, sampled every 10 to
30 s, so each time is good to one sample interval; "t0" is the sample at which all 50 had
registered):

| Run | Idle timeout | Sampled cut |
|---|---|---|
| OKD router, stock timeouts | 30 s | 3 disconnects 33 s after the first connect sample, all 50 by 74 s |
| OKD router, route `timeout` annotation only (the server side) | 30 s client side | 2 disconnects 32 s after the first connect sample, all 50 by 63 s |
| HAProxy 3.2.25, the snippet above | 300 s | none at t0 + 332 s, all 50 at t0 + 362 s |
| HAProxy 3.2.25, the snippet without `http-reuse never` | 300 s | none at t0 + 332 s, all 50 at t0 + 363 s |
| OKD router, `clientTimeout` and `serverTimeout` 10 m | 600 s | disconnect counter 4 at t0 + 634 s and 51 at t0 + 664 s (it stood at 1 from t0 + 30 s: the mismatch check made then) |
| HAProxy 3.2.25, `mode tcp` with `send-proxy-v2` | 3600 s | none in the 10 minutes watched |

Read against the timeout: in the two 300 s runs the sample 32 s after it showed no
disconnect and the sample 62 s (63 s in the second run) after it showed all 50 gone; in the
10 m run the sample 34 s after it showed 3 of the 50 gone and the sample 64 s after it
showed all 50. So the first disconnect was seen 34 s after the timeout in the 10 m run and
between 32 and 62 s after it in the 300 s runs, and the cut was complete 62 to 64 s after
the timeout in all three. The two 30 s runs began to disconnect 32 and 33 s after the first
connect sample, when 47 and 50 agents had connected, and had cut all 50 by 74 and 63 s
after it. The sample interval (10 to 30 s) does not allow more precision, and why the cut
lands after the timeout rather than at it is not established. In every run the agents re-registered each
time with no mismatches, but each cut is a reconnect and a fresh session, so a short
timeout turns into constant churn, and every agent behind the proxy reconnects in the same
few seconds (see "Sizing the proxy and the gateway for a fleet" below). Raise **both** the
client and the server timeout; on OpenShift a route's
`haproxy.router.openshift.io/timeout` annotation changes only the server side (the second
row). The agent listener itself closes a connection that has carried no bytes for 180 s
on `sys.config.prod` and the reference configs (the plaintext default, demo and UAT
configs inherit 600 s), so behind a router the gateway is not what ends a quiet
connection.

**OpenShift / OKD router.** Measured on OKD 4.21.0-okd-scos.8 (single node, router
HAProxy 2.8.10), 50 agents, no route or router setting for connection reuse was needed.
What was needed:

- **Enable HTTP/2 on the router.** A stock router ships with HTTP/2 off, so no ALPN is
  negotiated and a gRPC client refuses the connection. Annotate the IngressController
  with `ingress.operator.openshift.io/default-enable-http2=true`. Red Hat's guidance for
  gRPC through the router is that HTTP/2 on the front end needs a custom certificate on
  the route and that HTTP/2 end to end works with a **re-encrypt** or **passthrough**
  route, not **edge**.
- **Use a re-encrypt route** with the gateway's certificate as the route's custom
  certificate (or a passthrough route, which keeps the agent's own TCP connection and
  needs no `forwarded_for`).
- **Raise the idle timeouts** as above: `spec.tuningOptions.clientTimeout` and
  `serverTimeout` on the IngressController.
- **Set the listener to `forwarded_for`** with `trusted_hops => 0`. With `hostNetwork`
  the gateway sees the router as the node's OVN management address (10.217.0.2 on the
  test cluster), not the router pod's. If `yuzu_gw_grpc_origin_ignored_total{reason="untrusted_source"}`
  rises for traffic that came through the router, `sources` does not name the address the
  gateway actually sees.

A second, sharded `IngressController` behaves the same and is a supported way to keep
agent traffic off the default router. A router run from a custom HAProxy template (the
`TEMPLATE_FILE` mechanism of the router image) also passed, but Red Hat does not support
custom templates or an unmanaged router on OpenShift 4.x (knowledge-base solution
5381141): treat it as your own proxy, not as the platform's. The ingress operator offers
no setting for `http-reuse`; an HAProxy of your own, configured as above, is the way to
control it. Repeat the check below after any change of OKD or router version: this was one
single-node cluster and one router pod, and several router replicas were not tried.

**Check it.** Run agents through the proxy for at least ten minutes, then check three
things in the gateway's `/metrics` and the server's audit log:

1. Connection pinning. `yuzu_gw_heartbeat_session_mismatch_total` and
   `yuzu_gw_heartbeat_rejected_total{reason="no_connection"}` must not rise, and the summary
   log line must not report `connection_mismatch=`. A router that is not pinning shows as a
   steady rise of the first, and as agents that re-register every few minutes.
2. Attribution. `yuzu_gw_grpc_origin_ignored_total{reason=~"no_claim|bad_claim"}` must not
   rise on a proxied listener, and the `source_ip` of the server's gateway-path registration audit rows
   (`enrollment.token_consumed`) must equal each agent's own address, with no
   `origin_observed=false` on them. The server writes the gateway origin to the audit log
   only on that action, so this check needs agents that enroll with an enrollment token
   (new agents, or a test agent registered with a fresh token); a `Register` without a
   token leaves no row to read. A rise of `untrusted_source` means `sources` does not name
   the address the gateway sees (see [Origin counters](#origin-counters) below).
3. Churn. `increase(yuzu_gw_agents_connected_total[10m])` should be close to the number of
   agents that came up in that window, and `yuzu_gw_agents_current` should be steady. An agent
   count that sawtooths with a period equal to a proxy idle timeout is a proxy cutting idle
   connections (see "Idle timeouts" above and "Sizing the proxy and the gateway for a fleet"
   below); a count that falls once and stays down is a proxy or network fault, not churn.

Repeat after any change to the router's configuration or version.

#### Which topologies were tested

| Topology | Gateway listener `origin` | Status | Evidence |
|---|---|---|---|
| Agents reach the gateway directly | `transport` (default) | MEASURED | OKD acceptance run A (agents direct to the gateway), and the eunit wire tests |
| Router or HAProxy only, terminating TLS | `forwarded_for`, `trusted_hops => 0`, `sources` = the proxy | MEASURED for HAProxy 3.2.25 (run C, 50 agents, 10 minutes) and the stock OKD 4.21 router (run B; router HAProxy 2.8.10; HTTP/2 enabled, re-encrypt route, `Append` policy) | Real client address attributed for all 50 agents in both; a forged `x-forwarded-for` ignored |
| Router run from a custom HAProxy template | `forwarded_for` | MEASURED, not supported by Red Hat (knowledge-base solution 5381141) | Run F; treat as your own proxy |
| HAProxy `send-proxy-v2` in `mode tcp` | `proxy_protocol`, `sources` = HAProxy | MEASURED (run D, 50 agents, 10 minutes) | Real address attributed for all 50; a forged PROXY header from a non-listed peer ignored; a client with no header is closed after about 1 s |
| PROXY protocol from a generic sender | `proxy_protocol` | MEASURED against a synthetic relay only | `yuzu_grpc_origin_wire_tests` (eunit) |
| F5 only, TLS passthrough, PROXY protocol by iRule | `proxy_protocol`, `sources` = the F5's self IPs | UNTESTED: no F5 was available. See "F5" below | none |
| F5 in front of a router (the gateway sits behind the router) | `forwarded_for`, `sources` = the router; `trusted_hops => 0` if the F5 hands the client address to the router by PROXY protocol, `1` if the F5 inserts `X-Forwarded-For` itself and the router appends the F5's address | UNTESTED, INFERRED from the header rules | none |
| Both an F5 path and a router path reach the gateway | Two listeners on two ports, one entry per path, each with its own mode and `sources` | UNTESTED with a real F5; the port-override rule for two agent listeners is covered by eunit | `yuzu_gw_app_tests` |
| 2000 or more agents behind a router or HAProxy | as above | UNMEASURED. The largest run is 50 agents. | none |
| Several router replicas | as above | UNMEASURED. One single-node cluster and one router pod were tried. | none |

The runs above were one OKD 4.21.0-okd-scos.8 single-node cluster and one HAProxy 3.2.25
container, on 2026-10-09 and 10; the raw logs are with the pull request record, not in the
repository. Only the INFERRED and UNTESTED rows are claims about code paths, not about a
product. Do not treat a MEASURED row as a statement about another version of the same
product.

**F5 (UNVERIFIED).** The `proxy_protocol` mode expects the F5 to prepend a PROXY protocol
header (v1 or v2) carrying the real client address to every TCP connection it opens to the
gateway, before any TLS bytes, with the virtual server in TLS passthrough (no TLS
termination). This is done in an iRule on the F5; no iRule is given here because none has
been run against the gateway and a plausible-looking one that has not would be worse than
none. What the iRule must achieve is the contract above: one header per backend connection,
first on the wire, carrying the client's address and not the F5's own. Test it with a lab F5
before relying on it: register an agent that presents an enrollment token through the virtual server and check
that the `enrollment.token_consumed` audit row's `source_ip` is the agent's address and that
`yuzu_gw_grpc_origin_ignored_total{reason=~"no_claim|bad_claim"}` stays flat. Two F5 behaviours
to plan for: a health monitor that connects to the PROXY-protocol port without sending the
header is closed by the gateway after about a second and the pool member then reads down, so
monitor another port; and the self IPs the F5 connects from are what `sources` must list.

**The listener must also be reachable only from the proxy** (a firewall rule, a Kubernetes
NetworkPolicy). `sources` is defence in depth, not a substitute: the trust decision is
made on the TCP peer, so the strength of the attribution is the strength of who can reach
that port. The management listener is never proxied: the boot guard refuses a
network-reachable management listener whose `origin` is not `transport`.

#### Sizing the proxy and the gateway for a fleet

Only 50 agents behind a proxy were measured. Everything below for larger fleets is
arithmetic or the proxy vendors' guidance, not a measurement; test your own proxy at your
own scale before relying on it.

- **One backend connection per agent connection.** The supported proxy topology needs the
  proxy to open one connection to the gateway for each agent connection and keep it for the
  life of the agent's connection. Pooling many agents onto one backend connection is
  **unsupported**: the per-connection cap of 8 sessions (`max_sessions_per_connection`) and
  of 32 concurrent streams on the agent listener (`max_concurrent_streams`) would apply to all
  of them together, the ninth `Register` on that connection is answered `UNAVAILABLE`, and
  heartbeat admission cannot tell the agents apart.
- **Gateway file descriptors.** Plan for about 1.5 to 2 times the agent count plus 200:
  old and new connections overlap for a moment after a proxy idle cut. 2000 agents need
  about 4000 or more; 10000 agents about 20000 or more. A systemd unit with
  `LimitNOFILE=65536` holds to about 30000 agents; the gateway services in the shipped
  compose files set no `ulimits`, so add `ulimits: nofile: 131072` to the gateway service and check
  the **hard** limit in `/proc/1/limits` inside the container (the BEAM raises its soft limit
  to the hard one). The agent listener's `limits.max_connections => 60000` assumes about 65536
  descriptors, so raising the descriptor limit alone changes nothing at the ceiling: raise
  `max_connections` with it (keep about 5500 descriptors below the limit) or the listener
  still stops accepting at 60000.
- **HAProxy.** Each agent costs two sockets (client side and server side). Set the global
  `maxconn` to about 1.5 times the agent count, `ulimit-n` to at least `2 * maxconn + 100`,
  and do not set a `maxconn` on the `server` line below that; check `show info` on the
  stats socket for `Maxconn` and `Maxsock`.
- **OKD / OpenShift router.** `spec.tuningOptions.maxConnections` on the IngressController
  is shared by every route the router serves.
- **Idle timeouts above 180 s** on both sides (three times the agent's 60 s ping), and expect
  a herd: when the proxy cuts every idle connection at once, every agent reconnects within
  seconds (50 agents did in the runs above; thousands is unmeasured). The gateway asks for a listen
  backlog of 4096; raise `net.core.somaxconn` on the gateway host for fleets of 10000 or
  more, or the kernel caps it lower.
- **CPU for new connections.** Each new TLS connection costs CPU, and a gateway with too little loses
  agents. Measured on 2026-12-17 (synthetic agents, loopback): a gateway limited to one core was
  restarted while about 1,100 other TLS connections a second were opened to it. Of its 3,000 agents
  about 480 were back after two and a half minutes, commands to the others failed as not connected, and
  all were back 204 s after the extra connections stopped. The second gateway and its agents were not
  affected: a containment command reached 100 of them in 0.2 s. So give each gateway several cores, let
  only the networks of your agents reach port 50051, and limit new connections for each source in front
  of the gateway. To contain a device whose gateway is overloaded, write a quarantine record: the server
  applies it when the device is connected again, while a direct command is not repeated.

#### Origin counters

`yuzu_gw_grpc_origin_ignored_total{mode,reason}` counts calls on a proxied listener whose
claim was not used. The origin is resolved **per RPC stream**, so only a connection that
opens a stream is counted: an L4, TCP, TLS or PROXY-`LOCAL` health check opens none and is
never counted, and only an HTTP/2 health check that makes a call would be. Both labels
come from closed sets, and an address is never a label or a log field. The counters carry
no listener label.

| Reason | Meaning | What the call is attributed to |
|---|---|---|
| `untrusted_source` | The TCP peer is not one of the `sources`, so any claim was ignored. | The TCP peer. |
| `no_claim` | A trusted proxy sent nothing to read on a connection that went on to make a call: a PROXY `LOCAL` command, or no `x-forwarded-for` header. | No observation (empty; the server records `origin_observed=false`). |
| `bad_claim` | A trusted proxy sent something that is not usable: a PROXY header whose address family has no address (`UNSPEC`, unix), an `x-forwarded-for` with fewer than `trusted_hops + 1` entries, or a selected entry that is empty, longer than 64 bytes, or not a bare IP address (a port, brackets, a leading zero, `1.2.3`). | No observation. |

A steady `untrusted_source` rate means something other than the proxy is reaching the
listener (or `sources` is wrong): fix the network rule, not the counter. A steady
`no_claim` or `bad_claim` rate on a proxied listener means the proxy is not giving the
gateway an address it can use (HAProxy without `mode http`, a missing `option forwardfor`,
a PROXY `LOCAL` connection that goes on to make a call): the shipped alert rules
`YuzuGatewayOriginUnusable` and `YuzuGatewayOriginSourcesMismatch` fire on these two
conditions. `yuzu_gw_grpc_dropped_data_bytes_total{reason}` is the request bytes the layer
discarded in a state that must not run a handler (`extra_request_data`, `stream_ended`).

### Moving the agent edge to mutual TLS

Agent identity at the gateway is application-layer: the agent listener encrypts the hop and
authenticates the gateway to the agent. On a listener with `witness_client_cert` (stage 2a, the
shipped `sys.config.prod` and reference configs) a client certificate is requested and only
**witnessed** and forwarded to the server, which verifies it; the gateway itself checks nothing and
serves peers with no certificate. On a listener without it (stage 1) a certificate is neither
requested nor checked. The move to client certificates has three stages. Only the first two (with
2a) exist in code today, and the second enforces nothing.

1. **One-way TLS.** `tls => #{..., verify => verify_none,
   fail_if_no_peer_cert => false}`. The shape of a listener without `witness_client_cert` (stage 2a below adds it).
2a. **Witness the certificate for the server (shipped, WP01).** `tls => #{..., verify => verify_peer,
   fail_if_no_peer_cert => false, witness_client_cert => true}`, which is what `sys.config.prod` and the
   reference configs now carry. The listener asks for a client certificate, accepts whatever the client
   presents at the TLS layer (so a stale or foreign leaf cannot lock an agent out, which stage 2 below
   would), and `yuzu_gw_agent_service:register_checked` puts it in `RegisterRequest.gateway_attested_peer_cert_pem`
   with `gateway_attests_peer_cert => true`, **overwriting** whatever the agent sent. The server decides
   whether it proves the agent id (chains to its own CA, valid now, an agent leaf, CN equals the id, not
   revoked) before it re-admits an already-enrolled id; see `docs/pki-architecture.md` "Re-registration
   proof (WP01)" and [Upgrading](upgrading.md#behaviour-change-re-registering-an-already-enrolled-agent-can-require-proof-of-its-identity-wp01). The gateway enforces nothing itself and a peer with no
   certificate is still served.
2. **Request a certificate, enforce nothing (available now, configuration only).**
   `tls => #{..., verify => verify_peer, fail_if_no_peer_cert => false}` asks every client
   for a certificate and still serves agents that have none (an agent that has not
   enrolled yet has none). A handler can see the certificate the client presented
   (`yuzu_grpc:peer_cert/1` returns its DER, or `undefined`); `yuzu_gw_agent_service:register_checked`
   reads it only on a listener that sets `witness_client_cert` (stage 2a) and nothing at the
   gateway refuses a call because of it. A certificate that is presented but invalid
   (expired, wrong CA) still aborts the handshake under `verify_peer`, whatever
   `fail_if_no_peer_cert` says, so an agent with a stale leaf would be locked out: check
   that before using this stage on a fleet.
3. **Enforcement (not built; designed in ADR-0074's update of 2026-12-06 and ADR-0080).** In that
   design every agent carries an enrollment package certificate and the listener requires one. Until
   ADR-0074's S8 flip, the rest of this stage describes the code. An `auth_fun` refuses
   every peer without a certificate, and the agents that have not enrolled have none, so
   enforcing certificates needs more than configuration: enrollment has to be separated
   from the enforced surface (a listener that serves only `Register`, and a per-listener
   method allow-list, which the layer does not have yet). The cryptographic agent
   identity work is tracked in #1292 and the design in #5578.

**Never put an `auth_fun` on the agent listener as it stands today.** It would refuse
every agent without a certificate and cut agent bootstrap fleet-wide, so boot refuses an
`auth_fun` on any listener that serves the agent service (`agent_pb` in `service_protos`, or the
AgentService as a key of `services`); a combined agent-and-management listener is covered.

How this interacts with a proxy: behind `proxy_protocol` the certificate still reaches
the gateway (TLS passes through the balancer), so stages 2 and 3 are possible. Behind
`forwarded_for` the router terminates TLS, so the certificate the gateway sees is the
router's and cannot identify an agent; the layer refuses `forwarded_for` together with
an `auth_fun` for that reason.

### Distribution Cookie (Required in Production)

The gateway enables Erlang distribution (`-name` in `config/vm.args.src`) for
clustering and remote-shell/`recon` access. The distribution **cookie is the
sole authentication for inter-node RPC** — any host that can reach EPMD
(TCP 4369) with the cookie can execute arbitrary code on the gateway node.

Supply it at boot from the `YUZU_GW_COOKIE` environment variable:

```bash
export YUZU_GW_COOKIE="$(openssl rand -hex 32)"   # strong, unique per cluster
```

`vm.args.src` carries **no fallback cookie**. A cookie committed to the
repository is unauthenticated RCE (#659), and the in-VM boot guard
(`yuzu_gw_app:check_distribution_cookie/0`) only runs after distribution is
already listening, so the refusal is made **before the VM starts**. One shell
policy, `deploy/docker/gateway-cookie-policy.sh` (installed as
`/opt/yuzu_gw/gateway-cookie-policy.sh`), is shared by both callers: the cookie
must be 32 to 255 characters from `[A-Za-z0-9._~+=-]`, must not start with `-`
or `+`, and must not be the published default. (Whitespace, CR/LF, backslash,
`&` and `$` are refused: busybox and GNU awk disagree on a backslash, so
replicas would compute different cookies, and a `\&` makes the release start
script loop forever.)

- The container entrypoint (`deploy/docker/gateway-entrypoint.sh`) exits 1 with
  the reason when the cookie breaks the policy.
- The systemd unit refuses the same in an `ExecStartPre`, with **no override**.
- `YUZU_GW_ALLOW_DEFAULT_COOKIE=1` (single ephemeral dev/CI node only) does not
  restore a known cookie: when the cookie is empty or *exactly* the published
  default, the entrypoint substitutes a fresh random per-boot cookie that is never
  logged. The override replaces nothing else: a custom cookie that is shorter
  than 32 characters, or that **starts with** the published literal, is refused
  like any other weak cookie. A real shared cookie that contains the literal
  elsewhere is kept, so replicas still agree. **N replicas on the override are N singletons that cannot
  cluster** (each draws its own cookie). A node advertising `127.0.0.1` (the
  single-node default) also has its distribution listener and EPMD bound to
  loopback; a node advertising a routable address is protected by the random
  cookie only.
- **Tarball / manual installs:** the unit needs `/opt/yuzu_gw/gateway-cookie-policy.sh`.
  The release tarball ships it (and `yuzu-gateway.service`) inside its single
  top-level directory `yuzu-gateway-<version>-linux-x64/`, so extract it with
  `mkdir -p /opt/yuzu_gw && tar xzf yuzu-gateway-linux-x64.tar.gz -C /opt/yuzu_gw --strip-components=1`
  and install the bundled unit to `/etc/systemd/system/` (then `systemctl daemon-reload`)
  (or copy `deploy/docker/gateway-cookie-policy.sh` from the source tree into
  `/opt/yuzu_gw/`). If it is missing the unit fails with
  `.: cannot open /opt/yuzu_gw/gateway-cookie-policy.sh: No such file` (exit 2)
  and, after the restart limit, `start-limit-hit`.
- A start that bypasses both (running `bin/yuzu_gw` by hand, the
  `Dockerfile.gateway.chisel` demo image, which has no entrypoint) boots with
  OTP's own per-host random `~/.erlang.cookie` (the empty `-setcookie` line that
  `vm.args.src` leaves when `YUZU_GW_COOKIE` is unset is accepted by the VM, which
  creates that 20-character file, mode 0400, and uses it; checked against a real
  release boot and by case V of `tests/shell/test_gateway_entrypoint_cookie.sh`),
  which the in-VM guard then refuses (too short) unless the override is set. If `$HOME` is unwritable the VM
  cannot create that file and crash-loops; supply `YUZU_GW_COOKIE`. On these
  paths there is also no character check: a cookie containing `\&` makes the
  release script's `replace_os_vars` awk loop forever at 100% CPU with no log, and
  a backslash is dropped by busybox awk but kept by GNU awk. Keep `YUZU_GW_COOKIE`
  to `[A-Za-z0-9._~+=-]` there too.

All nodes in a cluster must share the same `YUZU_GW_COOKIE`. A single-node
deployment sets either a strong cookie, or `YUZU_GW_ALLOW_DEFAULT_COOKIE=1` for
a throwaway rig.

**Distribution is not encrypted.** Erlang distribution here is plain TCP: the
cookie authenticates the connection handshake only, it gives no confidentiality
or per-message integrity. Cross-node command traffic (including plugin
parameters) therefore must only cross a network you trust. Keep EPMD and the
distribution range on a dedicated cluster network and firewalled to the other
gateway nodes. There is no encryption and the cluster network must be trusted and
firewalled; TLS distribution (`-proto_dist inet_tls`) is not shipped and is
tracked as #8158 (decision pending; owner: Fraser Jarvis; review by 2027-02-17). Do not run
a multi-node gateway cluster across an untrusted network.

The same guard also **refuses a cookie shorter than 32 characters** (HA WS-4
`#4555`): DNS-based cluster discovery means a node dials addresses it did not
choose by hand, and the distribution handshake's initiator sends the cookie
hash first — a short cookie is brute-forceable offline from a
legitimately-dialing node, a materially different exposure than a hand-typed
static seed list carried. `openssl rand -hex 32` above already clears this
floor with room to spare. The in-VM guard
(`yuzu_gw_app:evaluate_cookie`) under `YUZU_GW_ALLOW_DEFAULT_COOKIE=1` tolerates
an **empty, short, exactly-default or literal-containing** cookie on an
entrypoint-less start (`docker run --entrypoint`, a hand-run `bin/yuzu_gw`, the
chisel image). The container entrypoint is stricter, and the systemd unit has no
override: the entrypoint replaces only an empty or exactly-default cookie and
refuses a short cookie or one that starts with the literal even with the
override. A unit test pins the in-VM tolerance, so changing it is a visible
decision.

**Firewall ports for multi-node clustering (HA WS-4 `#4555`).** Alongside
EPMD (TCP 4369, above), a clustered gateway also needs the Erlang
distribution listener range **TCP 9100-9105** (`inet_dist_listen_min`/`_max`
in `config/sys.config`) reachable between every node. This range is
per-HOST, not per-cluster: one container is one network namespace, so every
containerized node binds the same first port (9100) with no collision — the
6-port range only matters for a dev/test rig running multiple gateway nodes
on ONE host, where each needs its own port from the range. Both EPMD and the
distribution range should be firewalled to ONLY the other gateway nodes,
never exposed publicly — the cookie is the authentication, but a closed
network is still the first line of defense.

> **IPv4-only.** Cluster discovery (DNS seed-name resolution, the
> entrypoint's local-interface intersection, and the static
> `YUZU_GW_SEED_NODES` override) is IPv4-only in this release. An
> IPv6-only Docker network degrades to N isolated single-node gateways —
> each resolves zero peers and boots standalone (fail-open, per design),
> rather than failing to start. `yuzu_gw_cluster_peers_resolved` staying
> at 0 is the signal to check for this. AAAA support is tracked as a
> follow-up.

> **Never set `YUZU_GW_ALLOW_DEFAULT_COOKIE=1` in production.** It lets a node
> start without an operator-supplied cookie (a random per-boot one is used by the
> entrypoint; the in-VM guard only warns for a start that bypasses the entrypoint); it
> exists only for ephemeral dev/CI stacks (where it appears in the UAT compose
> files). On `.deb`/`.rpm` installs the cookie is auto-generated into
> `/etc/yuzu/gateway.env`. **Rotate** it by writing a new value there — and to
> every cluster node identically — then restarting the gateway.

### Server-Side Setup

The C++ server must be started with the `--gateway-upstream` flag specifying
the address and port for the GatewayUpstream service. This port must match the
port of the `default_channel` endpoint in `{yuzu_gw, [{upstream_client, ...}]}` (see
[The upstream client](#the-upstream-client); `upstream_port` is read by nothing):

```bash
yuzu-server --gateway-upstream "0.0.0.0:50055"
```

> **Gateway origin-IP attribution (#1064, #1172).** On the gateway `ProxyRegister`
> path the server's transport peer is the gateway. The gateway therefore sets
> `RegisterRequest.gateway_observed_peer` itself on every registration, to the
> address it decided for the caller (the TCP peer, or the address a trusted proxy
> vouched for, see [Client addresses behind a proxy](#client-addresses-behind-a-proxy)),
> and discards whatever the agent put in that field; on a proxied listener whose proxy
> gave no usable address it sends the field empty, and the server then records
> `source_ip`=the gateway node and `origin_observed=false`. Otherwise the server records
> `source_ip`=that address and `gateway_ip`=transport peer. Behind a load
> balancer or router with no `origin` configured, the address is the balancer's and
> nothing flags it: configure `origin` to get the agent's. Upgrade every gateway: an
> older one still forwards the value the agent sent.

### What happens when the server restarts

This section covers a server process restart while a gateway stays up and its
agents stay connected to it. The agents do not notice. The route directory in
Postgres survives the restart, so the restarted server still resolves every
session and keeps acknowledging heartbeats and renewing leases; but its
in-memory registry is empty, so it lists those sessions in every
`BatchHeartbeatResponse` until it has rebuilt them (see
[BatchHeartbeat Message](#batchheartbeat-message)). A gateway that reads that
answer re-registers the listed agents upstream without operator action.
This needs a gateway that carries the reconcile (#1197); with an older gateway
the listing is ignored and the registry stays empty until the agents
re-register (the behaviour under "Without the reconcile" below). If the
gateway's circuit breaker opened during the outage, the verdict is dropped while
it is open; once the breaker has closed, the next verdict lists the agents again,
and the gateway replays the agents the verdict lists. If the server's route
directory also lost those sessions and does not know most of that batch, the
gateway replays every agent it holds (see "Several agents and a long outage" and
"What starts a full replay" below).
Restart the gateway to deploy this behaviour. It needs the server and the gateway
of the same build: the server sets `directory_unknown_session_count` and the
gateway reads it.

**Upgrade day.** The server is upgraded first, so the server restart that ships
this fix meets the old gateway, and agents behind it can read offline after that
restart (the behaviour under "Without the reconcile" below; observed on one rig
after a SIGKILL restart, a graceful upgrade restart was not tested). Upgrade the
gateway and restart it: from then on a server restart recovers without operator
action. A gateway restart disconnects every agent that node holds, so it is a
fleet-wide reconnect for the node, and what the agents do next depends on their
build. OBSERVED (a graceful gateway restart, see "Connection drain" under
[Heartbeat admission](#heartbeat-admission) and "Agent dependency" below): released v0.13.0 and v0.14.0-rc6 agents with
default settings did not re-register and stayed wedged, and v0.12.0 never
re-registered; an agent build with the #5183 fix (bug #2182, shipped in 0.15.0) re-registered in 11 to 12 s. So before you restart the gateway, upgrade the
agents behind it to a build that includes #5183 where you have one, or expect to
restart the agent service on every released agent behind that gateway. Whether
restarting only the gateway recovers agents stranded by an earlier server restart
was NOT tested. INFERRED from the code: a reconnecting agent registers again
through the gateway and the running server accepts it, which holds only for an
agent build that re-registers by itself; released agents do not (see
"Agent dependency" below).

**Convergence window after a server-only restart.** Until the replay has
re-proxied an agent, the restarted server has no local session for it:
`yuzu_agents_connected` reads 0 and then ramps, the device list in
`/api/agents` and the dashboard fills in as agents are replayed, and
`YuzuAgentFleetDrop` can fire if the ramp outlasts its 2 minute window (expected
for a fleet of 10,000 or more; correlate it with the gateway
`Registration replay` INFO lines). Heartbeats are acknowledged and leases
renewed throughout, so nothing is reaped meanwhile and you must not restart the
gateway. The replay is paced by permits (#5695): the per-session guard is
`registration_replay_session_guard_ms` (default 10 s), and up to 24 `ProxyRegister`
replays run at once (`upstream_replay_concurrency`), so the rate is 24 divided by the
round trip: at 100 ms per call that is about 240 agents per second, and 10,000
agents take about 42 s (arithmetic; measured with a mocked server: 5,000 agents in
10.7 s at 50 ms per call; before #5695 the drip sent one at a time with a 20 ms gap:
about 8.3 agents per second and 1,200 s; the table under "Several agents and a long
outage" gives the older figures),
and the queue holds `registration_replay_queue_max` (10,000) entries. Each
response lists at most 4,096 ids, so a larger fleet converges over several
rounds. Scope targeting and command dispatch reach agents through the directory
fallback during the window; the fleet views that read only the local registry
do not.

**What you should see** (new gateway and new server, one core replica):

| Where | Level | Line | Meaning |
|---|---|---|---|
| gateway | INFO | `Registration replay: heartbeat verdict named N session(s); queued Q, not local L, already queued A, within guard G, queue full F` | One verdict was handled. Logged at INFO when Q is at least 1, at DEBUG otherwise. It carries counts only, no session ids. |
| gateway | DEBUG | `Registration replay: re-proxied <agent> (adopted session <id>)` | One agent was re-proxied by the replay drip, one line per agent. |
| gateway | INFO | `Flushed N heartbeats in M chunk(s)` | A flush needed more than one chunk (about 3 MiB each), which is expected after a long server outage. It is logged at INFO only when M is greater than 1; a flush of one chunk is logged at DEBUG. The line carries counts only: no log line or metric shows the size of a chunk. |
| server | INFO | `[gateway] ProxyRegister succeeded: agent=..., session=<the pre-restart session id>` | The server accepted the replay and relearned the session under the id the agent already holds. |
| server | DEBUG | `[gateway] ProxyRegister: adopted presented session ... (store-confirmed=true)` | The presented session was adopted; `store-confirmed=true` when the routing directory confirmed it. |
| gateway | WARN | `Circuit breaker: OPEN (will probe in <ms>ms)` | The upstream circuit breaker opened (with several upstream endpoints this is ONE endpoint's breaker: the `Circuit breaker:` lines then end with ` [endpoint host:port]`, with one endpoint they are unchanged, and the gateway keeps serving on the others, see [Per-endpoint circuit breakers](#per-endpoint-circuit-breakers)). A verdict that arrives while it is open is dropped and counted in `yuzu_gw_heartbeat_verdict_dropped_total{reason="circuit_open"}`; the matching line `heartbeat verdict named N session(s) while the circuit is open; dropped` is DEBUG, so at the default log level you see the counter and this warning, not that line. While the breaker is open, the whole `/readyz` answer is 503 `not_ready` (`circuit_breaker` is false in its checks), and the shipped guidance is that a load balancer probes `:8081/readyz`, so an open breaker can take this node out of rotation (INFERRED from `yuzu_gw_health.erl`; not run). Wait: do not restart the gateway, unless the repeating-failure signature in the next two rows applies. The replay runs after the breaker goes half open (INFO `Circuit breaker: open -> half_open (allowing probe RPC)`; `/readyz` reads ready again from that point), and the probe closing it logs INFO `Circuit breaker: half_open -> closed (probe succeeded)`. |
| gateway | WARN | `Circuit breaker: half_open -> open (probe failed, increasing backoff)` | The probe failed, so the breaker is open again for a longer time (the backoff doubles up to the cap). The probe is either a call-path RPC or, when notifications are held, the head held notification (see "Stream Status Notification"); a notification probe that fails as a breaker failure also logs a `Failed to notify stream status for <agent>` WARN (see that row), and a probe worker that is killed without a result logs a different WARN instead (described in the same row). Read the reason in that line and the `code` label of `yuzu_gw_upstream_rpc_errors_total{rpc_name="notify_stream"}` first (a probe killed at its deadline has neither: it logs the `did not answer within` line (later in this table) instead, and does not move that counter). A transport reason (`timeout`, `econnrefused`, a TLS handshake error) means the server is down, frozen or unreachable from the gateway: escalate to the server and check that it is healthy and reachable. Restarting the gateway does not help and reconnects every agent it holds. The SAME agent id in that line at every cycle is expected in this case too, because a failed probe goes back to the head of the queue (OBSERVED on a rig: the same head was probed again at every half open period while the server stayed down), so a repeating id alone does not identify the cause. A probe whose outcome is neutral (a local encode failure, or a server status that means the request itself was wrong) does not produce this line: see the next row and the `Failed to notify` row. |
| gateway | WARN | `Evicted held stream status notification for <agent>: it cannot be encoded (<Class>:<Why>); the circuit breaker is not affected` | A held notification that cannot be encoded inside the gateway is not a probe failure, because the request never left it: a local encode exception does not move the breaker at all (see "Known limits"), so it does not produce the `half_open -> open` line. The signature is `Upstream RPC NotifyStreamStatus raised <Class>:<Why>` (for example `error:badarg`) with `yuzu_gw_upstream_rpc_errors_total{rpc_name="notify_stream",code="encode"}` rising, followed, when it was the probe, by this eviction line. The breaker state does not change, the entry is evicted from the store, and the next held notification is probed at once. Nothing blocks behind it and `ProxyRegister` and `ProxyInventory` are not refused because of it (INFERRED from the code and unit tests, not run on a rig). |
| gateway | WARN | Reading an eviction or a `raised` line | What an eviction means for the agent: an evicted `CONNECTED` leaves the agent acknowledged by the server but not dispatchable until it reconnects, and an evicted `DISCONNECTED` leaves it looking online in the server's registry until its route lease expires. Every field of a notification is bounded, sanitised or minted by the gateway or the server before it is held, so a repeating eviction points at the gateway or its encoder, not at that agent. The agent id appears only in the eviction line: the `raised` and `Register refused` lines carry none, so for those discriminate by the `code` label of `yuzu_gw_upstream_rpc_errors_total`, by the `<Class>:<Why>` reason in the line, and by the ` (N similar line(s) suppressed since the last)` suffix, and treat `code="encode"` as a local encoder fault (see "Known limits"). A gateway restart is not the remedy, because it removes only the held entries and reconnects every agent the node holds. An `Upstream RPC ... raised` line with no eviction line comes from a call-path RPC or from an ordinary notification worker. For a call-path RPC (and for a probe) an exception raised by the request encoder does not move the breaker, whereas any other exception out of the call, every transport error and timeout, and every server status outside the request-fault set (3, 5, 6, 9, 11) is a breaker failure. An ordinary notification worker feeds the breaker by the same rule, but only while the breaker is closed and still in the generation the worker started in. Whatever the breaker state, an encoder exception or a request-fault status retires its entry as lost (`yuzu_gw_upstream_notify_lost_total{reason="rejected"}`), and any other failure puts the entry back at the head of the store to be retried (`yuzu_gw_upstream_notify_requeued_total`); either way it logs `Failed to notify stream status` (next row) (INFERRED from the code and unit tests, not run on a rig). |
| gateway | WARN | `Failed to notify stream status for <agent>: <reason>` | One `NotifyStreamStatus` call failed. It is logged for an ordinary notification worker and once for every failed (not killed) breaker probe that is a notification. A probe worker that is killed without a result does not log this line: it logs `Notify probe worker for <agent> exited without a result: <reason>` instead (see the next row), and a probe killed at its own deadline logs the `did not answer within` line instead of either (the row after next) and does not increment `rpc_errors_total`. For an ordinary worker it means that one agent's `CONNECTED` or `DISCONNECTED` did not reach the server on that attempt. It is held again at the head of the store and retried, whatever the breaker state (`yuzu_gw_upstream_notify_requeued_total`; if a newer notification for the same session was held meanwhile, that one is sent instead and the old one is counted in `notify_coalesced`). While the breaker is closed, and the worker was started in the breaker's current generation, the failure counts against the breaker like a failed call, so a server that keeps failing gets at most about the failure threshold (5) of retries, plus the sends already in flight, before the breaker opens and the half open probe takes over. Two outcomes are not retried and do not move the breaker: a server status that blames the request (3, 5, 6, 9, 11) and a request that failed to encode in the gateway; both are counted in `yuzu_gw_upstream_notify_lost_total{reason="rejected"}` (see the `at_capacity` row for the effects on the server). During a planned stop's last gasp a failed send is not retried (`reason="shutdown"`). None of these is counted in `notify_dropped` (INFERRED from the code and unit tests, not run on a rig). For a probe that failed as a breaker failure (a transport error, a timeout, a server status that counts, or an exception out of the client) it is followed by the `half_open -> open` WARN above and the notification stays held. A probe with a neutral outcome has no `half_open -> open` transition: the breaker stays half open until a real RPC or probe decides. A probe whose request cannot be encoded in the gateway logs the eviction WARN described two rows up instead of this line, and the entry is evicted; a probe answered with a request-fault status (3, 5, 6, 9, 11; the server cannot return one for `NotifyStreamStatus` today) logs this line and the notification is retired, not requeued. The reason is the call's error: an `internal` error with the message `timeout` (the server did not answer within 5 s: frozen or overloaded), `econnrefused` (nothing is listening), a TLS handshake error (see `yuzu_gw_upstream_tls_handshake_failures_total`), or an `rpc exception <Class>:<Why>` (an exception inside the call; a request that failed to encode in the gateway is one of these and is counted as `code="encode"`, and for it the breaker is not touched, an ordinary worker loses the entry and a probe evicts it, see the previous row). The line names the agent id only, never a session id or a peer address. OBSERVED on a rig: 10 lines, one per stopped agent, when 10 agents were stopped while the server was frozen for more than 5 s with the breaker closed, and one line per failed probe in the failing-probe runs. |
| gateway | WARN | `Notify probe worker for <agent> exited without a result: <reason>` | This WARN is logged when the probe worker is killed and so returns nothing; it carries the agent id and a redacted reason only (never the notification), and is followed by the `half_open -> open` WARN and a requeue of the notification. On the rig run that killed a probe worker no such line existed, because the WARN was added afterwards; it is covered by unit tests and was not re-run on a rig (INFERRED from the code). |
| gateway | WARN | `Notify probe worker for <agent> did not answer within <ms>ms and was killed; the notification is held again` | The half-open probe did not report within `notify_probe_timeout_ms` (default 15000 ms), so the gateway killed the worker and failed the probe: the notification goes back to the head of the queue and, while the breaker is still half open under the same generation, the `half_open -> open` WARN follows with the doubled backoff. One line per timeout. A second line can follow in the same half-open cycle when an earlier generation's probe times out after the breaker has re-entered half open (a call-path RPC failure reopened the breaker while that probe was out, and the deadline is longer than the breaker's open interval): that late timeout leaves the breaker as it is and the next probe is sent in the same cycle. The line carries the agent id (control characters replaced) and the configured milliseconds, never the notification. It means the upstream did not answer in time, or the connection attempt did not complete in time: check that the server is healthy and reachable, as for the `half_open -> open` row. A probe killed at its deadline increments neither `yuzu_gw_upstream_rpc_errors_total{rpc_name="notify_stream"}` nor logs `Failed to notify stream status` (the worker is killed before it reports), so do not look for either. The signals are this WARN, the `half_open -> open` WARN with its `Circuit breaker: OPEN (will probe in <ms>ms)` line, `yuzu_gw_upstream_circuit_transitions_total` cycling through open, half open and open, and a high `yuzu_gw_upstream_notify_pending`. A WARN that repeats while the server is healthy points at RAISING `notify_probe_timeout_ms` (see "Upstream client tuning") The notification may have reached the server before the kill, so it can be sent again (at least once). Covered by unit tests with a mocked client; not run on a rig. |
| gateway | WARN | `Server did not record the <event> stream status notice for <agent> (acknowledged=false; refused <n> time(s) over <ms> ms); sending it again in <ms> ms` (also `...; giving up after <ms> ms (<why>)` and `... during the planned-stop flush; not sent again`) | The server answered a `NotifyStreamStatus` with `acknowledged=false`: it did not record the notification, so the gateway holds it and sends it again (see "When the server does not record a notification"). At most one line a second; the next line says how many were suppressed. A line now and then is a session the server no longer knows or that a newer registration replaced; a steady stream, with `yuzu_gw_upstream_notify_unacked_keys` above 0, means the server is refusing to record sessions (`YuzuGatewayNotifyUnacknowledged`). `giving up` names a `DISCONNECTED` past `notify_unacked_disconnected_window_ms` or a full retry set. Covered by unit tests with a mocked client and the scale suite's `unacknowledged` case; not run against a real server. |
| gateway | WARN | `Register refused: the agent id is empty or longer than 256 bytes (size <N> bytes)` | A `Register` carried an agent id that the server would refuse (empty, missing, not a binary, or over 256 bytes) and was answered `INVALID_ARGUMENT` at the gateway edge with no upstream call; the circuit breaker is untouched. The line carries the byte size (0 for a value that is not a binary) and no agent id, so it cannot name the sender. At most one line per second, with a ` (N similar line(s) suppressed since the last)` suffix, so the number of lines is not the number of refusals: the counter `yuzu_gw_register_refused_total{reason="agent_id_length"}` counts every one, and it and the suffix are the two edge-refusal signals. A few refusals point at one broken or misconfigured client; a steady rate means clients are sending agent ids outside the bound. No gateway action is needed, because these cannot move the breaker (INFERRED from the code and unit tests, not run on a rig). |
| gateway | WARN | `Upstream Register failed: <reason>` (also `Upstream ReportInventory failed: <reason>` and `Upstream RPC <Method> failed: <Status> <message>`) | An upstream `ProxyRegister` or inventory call failed and the agent's request failed with it; the agent retries with its own backoff. The reason is `circuit_open` (the breaker is open), a server status, a transport reason, or `rpc exception <Class>:<Why>`. These lines are rate limited to one per second per kind, and the next line ends with ` (N similar line(s) suppressed since the last)`, so the number of lines is not the number of failed requests: during a genuine outage the per-event signal is the unlimited `Circuit breaker:` lines and the suppressed-count suffix, not a line per `Register` (a `circuit_open` rejection never reaches the call, so `yuzu_gw_upstream_rpc_errors_total` does not count it). `Upstream RPC <Method> failed: <Status> <message>` is limited only for the five request-fault statuses (3, 5, 6, 9, 11); the same line for any other status is not limited (INFERRED from the code and unit tests, not run on a rig). |
| gateway | WARN | `Agent <agent> answered a guardian signal with a failure: it keeps no copy of its guardian reports for the gateway to ask for; not asking again this session` | The gateway recorded that agent as keeping no copy (`no_custody`). Rate limited, so it names one agent an interval, not every agent: use `yuzu_gw_guardian_no_custody_agents` for the count. Expected from every agent that does not run a build that keeps a copy (#11101, in no released build). |
| gateway | WARN | `Agent <agent> answered a guardian signal with a failure that does not say it keeps no copy; its row is unchanged` | A failure that proves nothing about a copy (counted on `yuzu_gw_guardian_signal_replies_dropped_total`). The agent is asked again as usual. |
| gateway | WARN | `Agent <agent> gave no answer to a replay of its guardian reports within <s> s; it will be asked again` | A replay timed out (`yuzu_gw_guardian_signal_unanswered_total`). |
| gateway | WARN | `The guardian signal tick failed: <Class>:<Reason>` | The once-a-second signal tick raised. No signal went in that tick; the next tick runs. Not counted on any series. |
| gateway | WARN | `Failed to forward guardian message for <agent>: <reason>` | A Guardian forward ended as a retry or as `lost{rejected}` (an `INVALID_ARGUMENT` answer, shown as `{<<"3">>,<<"...">>}`, or a request the gateway could not encode). Rate limited: a burst is one line plus a count of the lines suppressed. See "Mass rejection is not defended at the gateway yet".
| gateway | WARN | `Refused a guardian message for <agent>: its payload is over <n> bytes or the whole frame is over <n> bytes` | A report over the size cap was refused (`lost{too_large}`). |
| gateway | WARN | `Upstream RPC <Method> raised <Class>:<Why>` with `yuzu_gw_upstream_rpc_errors_total{code="encode"}` rising | The gateway's own request encoder failed, so the request was never sent and the breaker is untouched (`error:badarg` is a field that is not valid UTF-8; `error:request_too_large` is a request over 4194304 bytes). A few lines are expected now and then, one per request the encoder rejected. A STEADY rise with every `Register` answered `INTERNAL` (`Upstream registration failed: {internal,<<"rpc exception <Class>:<Why>">>}`), the breaker CLOSED and `/readyz` ready is a systematic local encoder fault: nothing in the breaker or in readiness shows it, so this row is the discriminator. Read `<Class>:<Why>` first; if every agent is affected, escalate and fix the sender or the build; rolling back to the previous gateway build is possible but re-exposes the defect this change fixed (a request the gateway rejected locally counting as an upstream failure that can open the circuit breaker; see the security note in the release changelog), so prefer fixing the sender. A gateway restart does not help and reconnects every agent the node holds. The shipped `YuzuGatewayUpstreamErrors` alert fires only above 0.1 errors per second and has no `code` filter, so a slow stream of encode failures does not reach it; `YuzuGatewayUpstreamEncodeErrors` (about ten increases of `code="encode"` in 10 minutes, `increase()` being extrapolated, so a lone rejected request stays quiet; read the rate, not the firing alone) is the alert for this row. The line carries no agent id, so identify the cause by the `<Class>:<Why>` text and the `rpc_name` and `code` labels. With `code="exception"` instead, an exception out of the client or transport counts against the breaker on the `Register` and `ProxyInventory` call paths, on a stream-status notification (the half-open probe, and an ordinary notification worker while the breaker is closed and in the worker's generation; either way the notification is held again and retried) and on a registration replay; a guardian forward and the heartbeat buffer's own flush do not feed the breaker (INFERRED from the code and unit tests, not run on a rig). |
| gateway | CRITICAL | `Refusing to start: the cluster id (<source>) cannot be represented as UTF-8 (a code point above 16#10FFFF, a surrogate, or bytes that are not UTF-8). Set YUZU_GW_CLUSTER_ID, or cluster_id in sys.config, to a name made of valid Unicode characters.` | The gateway did not start: `<source>` is `YUZU_GW_CLUSTER_ID` or `the cluster_id application setting`, and the application start returned `{error, {invalid_cluster_id, env}}` or `{error, {invalid_cluster_id, app_env}}`. The value is never logged. Check the named source: for `sys.config`, a plain binary `<<"...">>` that holds a non-ASCII character is the usual cause (one holding code points above 255 is truncated to bytes and passes only if those bytes happen to be valid UTF-8), so write the name as a string (`"Z\x{FC}rich"`) or as `<<"Z\x{FC}rich"/utf8>>`; for the variable, check that the value is valid UTF-8 text. Correct it and start the gateway again; a restart without the fix will refuse again (see the `cluster_id` paragraph under "Configuration"; INFERRED from the code and unit tests, not run on a rig). |
| gateway | metric | `up == 0` for the gateway job, `YuzuGatewayDown`, or a unit that stays `failed` after a `cluster_id` refusal | The refusal is a boot failure, so the supervisor decides what you see. Under systemd, `deploy/systemd/yuzu-gateway.service` sets `Restart=on-failure`, `RestartSec=5`, `StartLimitIntervalSec=60` and `StartLimitBurst=3`: the unit is started at most three times in 60 s (the initial start plus two restarts) and is then left `failed`, which is reached within roughly 15 to 20 s of the first start (derived from those values, not measured). The unit's journal tag is `yuzu-gateway`, so `journalctl -t yuzu-gateway` shows the `Refusing to start` line (it names the source and never the value). Under the reference compose files the gateway has `restart: unless-stopped`, so it loops without ever being marked failed; read `docker logs` for the same line. In both cases the metrics endpoint is down, so Prometheus sees `up == 0` and `YuzuGatewayDown` fires after its 2 minute `for` (shipped in `docs/prometheus/yuzu-alerts.yml`). Fix the named source and start the unit again (`systemctl reset-failed yuzu-gateway` first if the start limit was hit). Whether the process exits with a non-zero status on this refusal, so that systemd counts it under `Restart=on-failure`, was not run; check `systemctl status yuzu-gateway` on your first rollout (INFERRED from the unit file, not run on a rig). |
| gateway | WARN | `ENV override: YUZU_GW_CLUSTER_ID cannot be represented as UTF-8; ignoring it (the value is not logged)` | The variable could not be converted. It is not applied, and because the variable is still set the gateway then refuses to start with the critical line above. |
| gateway | WARN | `Registration replay aborted: circuit open (N agent(s) not yet re-proxied)` | The breaker opened while the drip was running. The queue is dropped; the agents come back on a later verdict once the breaker has closed (a breaker recovery replays nothing by itself since #5695). |
| gateway | WARN | `Registration replay aborted: registry unavailable (N agent(s) not yet re-proxied)` | The gateway's registry process was down when the drip popped an entry, so nothing queued could be re-verified and the queue was dropped. This abort disconnects no agent. INFERRED from the code (not tested): a registry that died has lost its tables (see [Heartbeat admission](#heartbeat-admission)), so a later verdict finds no local session for these agents and counts them `not_local`; they are not listed again into the replay. They come back only through their own `NOT_FOUND` re-register path, which released v0.13.0 and v0.14.0-rc6 agents do not complete (see "Agent dependency" below). |
| gateway | WARN | `Registration replay: <agent> failed: <reason>` | A replay `ProxyRegister` failed. It counts as a failure for the shared circuit breaker (see "Replay failures feed the shared circuit breaker" below). |
| gateway | metric | `yuzu_gw_registration_replay_triggered_total{trigger="server_lost_state"}` rising | A heartbeat verdict reported (`directory_unknown_session_count`) that the server's route directory does not know at least half of the sessions of a heartbeat batch (and at least one per 64 agents this node holds, at most 16), or marked its list truncated while reporting at least one such session, and the gateway replayed every agent this node holds (see "What starts a full replay" below). Expected once after the server's route directory lost its sessions (a database wipe, for example); a server restart with the database intact does not start one. On a node holding under 128 agents, one unknown session in a batch of one or two is enough, so a single occurrence there is not by itself evidence of database loss (#10414). Rising again and again with the server up means the server keeps forgetting or refusing the replayed sessions: read the server's `ProxyRegister` lines. The `breaker` value of this label is no longer emitted (#5695): a breaker recovery replays nothing by itself. |
| gateway | metric | `yuzu_gw_heartbeat_coalesced_total` rising | Newer heartbeats of a session are replacing older buffered ones, one at a time. Expected during a server outage: heartbeats pile up between failed flushes and are merged, so the buffer stays at one entry per session. No action. The server's `yuzu_heartbeats_received_total{via="gateway"}` falls short of the number of heartbeats the agents sent for the same reason; that is not a loss of agents. |
| gateway | metric | `yuzu_gw_upstream_notify_pending` non-zero | Stream-status notifications are held (#4632). Check the breaker first: while it is open the entries are held by design and this is the common case (the `Circuit breaker:` lines above, `yuzu_gw_upstream_circuit_transitions_total`, and `/readyz`). One entry is sent as the probe when it goes half open and the rest drain in first in first out order once the probe succeeds (OBSERVED on a rig: 10 held entries waited 55 to 59 s, the probe closed the breaker, and the pending gauge was back at 0 about 2 ms after the half open transition). If the breaker is closed and the gauge stays above 0 for longer than a connect burst, read `yuzu_gw_upstream_notify_inflight` (at most 10; a value stuck at 10 means the workers are slow or stuck) and `yuzu_gw_upstream_rpc_errors_total{rpc_name="notify_stream"}`, whose `code` label separates a timeout (the server is slow or frozen) from `encode` (a request that failed to encode in the gateway: local, no breaker effect), from `exception` (an exception out of the client or transport) and from a transport error. A short rise is normal during a cold `Subscribe` wave: the gauge counts held keys and falls as the 10 workers drain them first in first out (INFERRED from the code; OBSERVED on a rig: 100 ms samples peaked at 660 to 762 held keys for 1000 agents (the one event-level trace of a run measured a maximum of 989) and at 1850 and 1906 for 2000 agents, and the gauge was back at 0 within about 0.3 s of the last `Register`, so a one second scrape does not see such a burst and a faster sampler is needed). The 3 a.m. diagnostic with no other tooling is `sys:get_status(yuzu_gw_upstream)` from a remote shell on the node: the state is shown redacted, with `cb_state`, `notify_pending_len` (a count) and `notify_probe_held` (whether a probe is out), and no session ids or addresses (INFERRED from `format_status`, not run on a rig). An agent reconnect recovers one agent whose notification was lost; a held notification that can never be encoded does not hold the queue: as the half open probe it is evicted with a WARN, and with the breaker closed an ordinary worker loses it and logs `Failed to notify stream status` (see the `half_open -> open` row). Both gauges describe the current upstream client process only: after it restarts they start at 0, held entries are gone, and workers of the old process are not counted. |
| gateway | metric | `yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}` rising | The pending store was at its cap and a notification for a new key was lost at admission (#4632): a new key is admitted only while the held keys plus the key of a half open probe in flight stay below `notify_pending_max`. Each lost notification can leave one agent acknowledged by the server but not dispatchable until it registers again. Find out why so many distinct keys are held (a connect storm with the breaker open, or a server that answers too slowly for the 10 workers), or raise `notify_pending_max` in the `yuzu_gw` section of `sys.config` (read at start; a gateway restart disconnects every agent it holds, see "Upgrade day" above). The series has no agent label, so the affected agents cannot be listed from the metric. The counter does not include a notification lost after admission (a failed or killed worker, or a gateway stop with entries held). A lost `DISCONNECTED` has a different effect from a lost `CONNECTED`: the agent is not undispatchable, it looks online. When the server was only paused, its registry kept listing the stopped agent as online (OBSERVED on the previous build: all 10 stopped agents were still online 20 minutes after the server resumed; a server restart rebuilds the registry and does not list them). Its route row stays routable until the 90 s lease expires (OBSERVED after a server kill and restart with the `DISCONNECTED` requests lost: 30 routable rows for 20 live agents 51 s after the restart, 20 routable and 10 without a lease at 141 s), and the server's route reaper tombstones it at about 5 minutes and deletes it at about 10 minutes (OBSERVED at 282 s and 582 s after the server resumed, on the previous build). A command sent to such an agent in the meantime goes to a stream that no longer exists (INFERRED). |
| server | metric | An agent is acknowledged by the server (heartbeats accepted, `agents.online`) but commands to it fail with `503 no agent connected` | The second branch of #4632: the server knows the session but its dispatch placement was not published, because the `CONNECTED` notification was lost or refused. Read the server counters `yuzu_server_gateway_route_desync_total{op="notify_stream_status",outcome="unknown_session"}` (the notification named a session the answering replica does not hold), `{op="notify_stream_status",outcome="stale_connected_session"}` (a `CONNECTED` for a session that was no longer the current one) and `{op="deregister",outcome="session_mismatch"}` (a `DISCONNECTED` for a session that was already superseded; expected to rise a little when held `DISCONNECTED` notifications flush after an outage). After a server restart, `{op="notify_stream_status",outcome="unknown_session"}` also rises by about the number of notifications that were held: the held entries flush when the breaker closes, before the registration replay has re-registered the sessions on the new server, so the server answers each with `unknown_session` (OBSERVED on a rig: +10 for 10 held, with and without TLS). That rise is expected, not a fault; agents with a live stream converge through the replay's re-announce (INFERRED from the code). Restarting the agent service recovers an agent (OBSERVED earlier for any agent). The 90 s route lease is how long the durable row stays valid after the last renewing heartbeat; it is not an expiry guarantee for the server's in-memory belief about a session, which can last until that agent registers again on that replica (INFERRED from the code, not run). Limit, stated plainly: with several core replicas, if replica A still holds an old session of an agent while replica B registered a newer one, A can accept a late `CONNECTED` for the old session into its own in-memory registry; the durable route update refuses it, but the in-memory publication is not undone. No gateway-side change closes that case (INFERRED from the code, not run). |
| gateway | metric | `yuzu_gw_heartbeat_buffer_dropped_total{reason}` rising | The buffer is under pressure, typically after a long server outage. `snapshot_evicted`: older snapshots were dropped to stay under `max_heartbeat_buffer_bytes`, oldest first. `buffer_full`: the buffer held `max_heartbeat_buffer` sessions and a heartbeat of a new session was dropped, or it was still over `max_heartbeat_buffer_bytes` with no snapshot left and its oldest whole session was dropped. `snapshot_oversize`: one heartbeat larger than about 3 MiB was sent without its snapshot (see "Known limits" below for the agent side). `heartbeat_oversize`: a heartbeat still larger than about 3 MiB after its snapshot was removed, or with more than 512 status tags, or with a status tag key or value over about 64 KiB or more than about 256 KiB of tag bytes in total (checked before the UTF-8 repair, so such a heartbeat costs no repair work), lost all of its status tags and was forwarded without them. `heartbeat_invalid`: a heartbeat with a status tag that was not valid UTF-8 was forwarded with the invalid bytes replaced by replacement characters. The reason also counts tags removed because a tag was not a binary and a heartbeat dropped for a bad or empty session id (see "Heartbeat Batching"). `chunk_rejected`: one heartbeat that the server rejected with a non-transient status (for example `RESOURCE_EXHAUSTED`) was dropped so that it does not block newer heartbeats. `heartbeat_oversize` and `heartbeat_invalid` mean an agent, or a plugin on it, sent oversized or invalid status tags: only the tags of those heartbeats are lost or repaired, and liveness is unaffected because the heartbeat itself is forwarded and the session keeps renewing its lease. `chunk_rejected` means the server refused one heartbeat, which is lost; the agent sends the next on its own interval. The metric has no agent label, so identify the agent from the gateway log or debug log if one names it, and upgrade or fix that agent or the plugin that produces the tags; no other action is needed. Transient server trouble (server unreachable, timeouts) does not lose heartbeats: they stay buffered. The data lost for the first three reasons is only older heartbeat state, which the agents refresh on their own interval. No action unless `buffer_full`, `snapshot_oversize` or `snapshot_evicted` keeps rising after the server is back; if it does, check that the server is reachable and answering `BatchHeartbeat` (`yuzu_gw_upstream_rpc_errors_total{rpc_name}`), and consider raising `max_heartbeat_buffer_bytes` or `max_heartbeat_buffer` if your fleet is larger than the defaults assume. Do not restart the gateway for this: a restart disconnects every agent the node holds. |
| gateway | metric | `yuzu_gw_register_refused_total{reason="owner_start_backlog"}` rising | The gateway is refusing new `Register` calls (`UNAVAILABLE`, 14) because as many agent sessions are being started as `owner_start_backlog_max` allows (default 4000; see "Bound on agent sessions being started" under Configuration): it is starting sessions more slowly than agents ask for them, and takes no new registration until it has caught up. Refused agents retry with their own growing delay, and no sooner than the refusal's `x-yuzu-retry-after-ms` field says if they read it (`register_retry_hint_ms`), so a burst during a fleet reconnect clears by itself. If it keeps rising (the alert `YuzuGatewayOwnerStartBacklogShedding` fires once refusals have been counted in every 2-minute window for 3 minutes; its runbook is in the [metrics reference](metrics.md#yuzugatewayownerstartbacklogshedding)), look at `yuzu_gw_process_mailbox_len{process="agent_sup"}` and `{process="registry"}` (the two processes every session start goes through) and at the gateway's CPU. `yuzu_gw_owner_starts_inflight` is the number the bound compares with its setting. `yuzu_gw_agent_stale_starts_total` rising at the same time counts the starts that were abandoned before they registered. The metric has no agent label |
| gateway | metric | `yuzu_gw_session_limit_rejected_total` rising | A `Register` or `Subscribe` was refused because one gRPC connection already holds `max_sessions_per_connection` agent sessions (default 8; see "Per-connection session cap" for what counts). A stock agent holds one session per connection (INFERRED), so a rise means an L4 balancer, forwarder or client is carrying several agents on one connection (see "Per-connection session cap" under Configuration). A refused `Register` is answered `UNAVAILABLE` (14); a refused `Subscribe` is also answered `UNAVAILABLE` (14) and is counted the same. The agent retries either way. A count can be one too high for a moment, so on a connection near the cap a refusal can come one slot early (residual (4) there). If the topology is legitimate, raise the key in `sys.config`; the key is read once when the registry starts, so the change needs a gateway restart, which disconnects every agent the node holds (agents without the #5183 fix stay wedged after it), so plan it. The metric has no agent label. A refused `Register` leaves nothing on the server and no row on the gateway. Rows of a connection that closed stay counted for the dead connection key only, which no new connection uses, until `dead_connection_grace_ms` (default 15 s) has passed, so a reconnecting client is not refused because of them. |
| gateway | WARN | `Register failed: registry_unavailable` | The agent was answered `INTERNAL` (13) "Registration failed: registry unavailable". The gateway's registry process could not be reached for this `Register`: its table is missing, a call timed out, or the registry restarted and lost the row (see the `Registration replay aborted: registry unavailable` row). This line no longer covers a superseded `Register` (see the next row). The agent registers again with its reconnect backoff (read from the agent code). A sustained run of lines is not expected: check `/readyz` and the registry process. |
| gateway | INFO | `Register superseded by a newer registration` | Two `Register` calls of one agent id overlapped on one connection and the newer one committed first. The older one was answered `UNAVAILABLE` (14) and left no row; the registry is healthy. No action: the agent retries a non-OK `Register` with its reconnect backoff (read from the agent code). An occasional line is expected; a sustained run would mean an agent or forwarder keeps repeating `Register` for one agent id on one connection (INFERRED from the code, not observed). |
| gateway | WARN | `mgmt-plane peer rejected: <reason> (CA-issued cert is not authorization to command the fleet — see mgmt_peer_auth_mode, mgmt_peer_pins, mgmt_crl_source)` | A management-listener (`:50063`) stream was refused `UNAUTHENTICATED` by the peer authorization: the SPKI pin (#1422) and/or the server identity (#6016). `<reason>` is one of the closed set counted on `yuzu_gw_mgmt_auth_rejected_total{reason}` (`pin_mismatch`, `missing_server_auth_eku`, `no_pins_resolved`, `no_pins_configured`, `bad_peer_cert`, `bad_pin_config`, `no_uri_san`, `identity_mismatch`, `identity_unresolved`, `revoked`, `revocation_unknown`, `revocation_stale`, `crl_revoked`, `internal_error`); no certificate contents are logged. At most one line per reason per second (any holder of an install-CA certificate that reaches the port can provoke one per stream, N4); a line that follows suppressed ones ends `(N similar line(s) suppressed since the last)`. The counter counts every rejection; read it, not the log, for how many there were. A `pin_mismatch` burst right after the server rotated its leaf that stops within `mgmt_pin_refresh_ms` is the rotation window, not an attack; the server does not retry those streams, so the commands it forwarded in that window failed as `gateway_unauthenticated` (see [Certificate rotation and expiry](#certificate-rotation-and-expiry)). |
| gateway | INFO | `Management peer authorization: mode=<m> identity=<resolved, unresolved or not used (mode pin)> pins=<n> denied_serials=<n>` | Written once at boot by the management peer authorization guard (#6016): the mode in force, whether the server identity resolved (`not used (mode pin)` in `pin` mode, e.g. `mode=pin identity=not used (mode pin) pins=1 denied_serials=0`), how many `mgmt_peer_pins` entries are configured and how many serials `mgmt_peer_denied` lists. Read it after changing `mgmt_peer_auth_mode`, `mgmt_peer_identity` or `mgmt_peer_denied`. See [Authorizing the server by its identity](#authorizing-the-server-by-its-identity). |
| gateway | WARN | `Management peer authorization mode <m> could not resolve the server identity (no management listener whose cacertfile holds exactly one certificate, and no {yuzu_gw, mgmt_peer_identity}): <consequence>. Set {yuzu_gw, mgmt_peer_identity} to yuzu://<install>/server.` | The mode needs the identity and the gateway could not resolve it. The consequence text says `every management peer is refused (identity_unresolved)` in `identity` and `only a pinned key is admitted` in `identity_or_pin`. Set `mgmt_peer_identity`, which takes effect when the gateway next restarts. Written only where a management listener runs the authorization; a lab-rig plaintext listener never warns. |
| gateway | WARN | `{yuzu_gw, mgmt_peer_identity} (<explicit>) is not the identity derived from the management listener's cacertfile (<derived>)[ (they differ only in letter case: the install id is UPPER-case hex)]: no peer certificate of this install will match it. ...` | An explicit `mgmt_peer_identity` differs from the one the listener's single-certificate `cacertfile` derives: a typo, a lower-case copy of the fingerprint, or a value left over from before a CA re-root. Not a refusal. Correct it, or remove it to use the derived one. Not written in `pin` mode. |
| gateway | INFO | `Management peer deny-list (serials, upper-case hex as parsed): <list>` | Written only when `mgmt_peer_denied` is not empty: each serial as the upper-case hex it parsed to, with the decimal it equals (for example `255 (decimal 597)`), at most 20 and then `...`. Check it against the CA inventory: a decimal serial you wrote is read as hex, and this line shows what is actually denied. |
| gateway | CRITICAL | `Refusing to start: invalid management peer authorization configuration: <defects>` | `mgmt_peer_auth_mode` is not `pin`, `identity_or_pin` or `identity`; `mgmt_peer_identity` is not `yuzu://<install>/server`; `mgmt_peer_denied` is not a list of `{serial, Hex}` (1 to 40 hex digits, at most 4096 entries); `mgmt_peer_pins` is not a list (a bare `{cert_file, Path}` typed over the shipped `[]`; it refuses boot in every mode, where it once passed boot under `identity` and then refused every peer at runtime as `bad_pin_config`); two management listeners derive different identities; or an identity over a `cacertfile` that is not demonstrably exactly one readable certificate while the mode is not `identity` with a pin configured (`identity_over_ca_bundle`). The defects are named in the line as `{bad_mgmt_peer_auth_mode,V}`, `{bad_mgmt_peer_identity,V}`, `{bad_mgmt_peer_denied,...}`, `{bad_mgmt_peer_pins,V}`, `identity_ambiguous` or `{identity_over_ca_bundle,Mode}`. A deny-list that is not a proper list, and a half-written `cacertfile`, are defects or "not one certificate", not a crash. The gateway does not start. A separate refusal of an exposed management listener names `no_mgmt_peer_pins`, `no_mgmt_peer_identity` or `no_mgmt_peer_pins_or_identity`. |
| gateway | WARN | `{yuzu_gw, mgmt_peer_identity} is set but mgmt_peer_auth_mode is pin, so the identity is ignored and only a pin admits the server. ...` | The identity was configured but the mode is `pin`, which is also what an unset mode means. Set `mgmt_peer_auth_mode` to `identity_or_pin` or `identity` if you meant to use it (read at boot; applying it restarts the gateway, only if its agents can take the disconnect, because agents without the #5183 fix stay wedged), or remove the identity. |
| gateway | WARN | `{yuzu_gw, mgmt_peer_auth_mode} is not set; defaulting to pin (the SPKI pins of mgmt_peer_pins only, as before #6016). Set it explicitly: identity admits the server by the install CA's server identity, which the shipped reference configs set and which a later release may make the default for an unset key; pin keeps pins only and is what bring-your-own certificates, --no-default-certs and a server given its own --cert/--key need, since they carry no identity. See docs/user-manual/gateway.md.` | The mode is not set, so the gateway chose `pin`, exactly as before #6016; nothing about admission changed. Set `mgmt_peer_auth_mode` explicitly: `identity` to admit by the install CA's server identity (what the shipped reference configs set), `pin` for bring-your-own certificates, `--no-default-certs` or a server given its own `--cert/--key`, which carry no identity (under `identity` every command is refused `no_uri_san`). Written only for a gateway that runs the management `auth_fun`. |
| gateway | WARN | `mgmt_peer_pins: the certificate at <path> cannot be read or is not a PEM certificate; it pins nothing until it is fixed (fail closed)` | The pin watcher (`yuzu_gw_mgmt_pins`) could not stat, read or parse a `{cert_file, Path}` pin that has never been read since the gateway started. That entry admits nothing until the file is readable and holds a certificate (picked up within `mgmt_pin_refresh_ms`); with no other pin resolved every management stream is refused `no_pins_resolved`. One line per change of state, not per stream. |
| gateway | WARN | `mgmt_peer_pins: the certificate at <path> cannot be read or is not a PEM certificate; the key last read from it stays pinned and is still admitted (deleting or damaging the file does not revoke it). Fix the file before the server rotates; to change or revoke the pin, replace the file with the new certificate` | The same failure on a pin file that was read before. The key last read stays pinned, so commands still flow; `yuzu_gw_cert_file_readable{role="mgmt_peer_pin"}` reads 0 and `YuzuGatewayMgmtPinUnresolved` fires after 2 minutes. Fix the file before the server's next rotation, which would otherwise be refused. Deleting, emptying or corrupting the file does not revoke the pinned key; see "Certificate rotation and expiry". |
| gateway | WARN | `{yuzu_gw, mgmt_crl_source} is not set: this gateway does not read the install CA's revocation list, so a server certificate the CA has revoked is still admitted ...` | The mode is `identity` or `identity_or_pin` and no CRL source is set, so a withdrawn server certificate is still admitted. Set `mgmt_crl_source` (see "Withdrawing a server certificate"); a later release will refuse to start without it |
| gateway | WARN | `{yuzu_gw, mgmt_crl_source} is set while mgmt_peer_auth_mode is pin: the revocation check applies to the pinned server certificate too ...` | In `pin` mode the CRL check still applies to every admitted peer, so the pinned certificate must be issued by the CA that signs the CRL, or every management stream is refused `revocation_unknown` |
| gateway | INFO | `Management CRL source: <source>; grace <n>s; refresh <n>ms; maximum validity <n>s` (or `not bounded`) | The resolved source at boot: for a URL, the host and path and the CA the gateway trusts to have issued the certificate presented there, and the `mgmt_crl_max_validity_s` in force (`not bounded` when unset) |
| gateway | NOTICE | `{yuzu_gw, mgmt_crl_max_validity_s} is set but mgmt_crl_source is not: no CRL is read, so the key has no effect.` | The validity bound is set and no CRL source is configured, so nothing reads a CRL and the key is inert. Logged once at boot at NOTICE, so it is visible at the default log level |
| gateway | WARN | `mgmt_crl_source: the CA's CRL is <n> bytes, <p>% of the <max> byte bound; past it every fetch is refused (too_large) ...` | A fetched CRL has passed 75 percent of the 16 MiB bound (12 MiB). Logged at most once an hour. The CRL only grows; plan a raise of the bound before it is crossed, and size the gateway's memory for parsing it (see "Limits", "Parse cost near the bound") |
| gateway | CRITICAL | `Refusing to start: invalid management CRL configuration: <defects>` | `mgmt_crl_source` is not one of the three accepted forms, uses `http`, carries userinfo or a fragment, has an unknown option, names a missing `cacertfile` or has none to default to, or `mgmt_crl_grace_s`, `mgmt_crl_refresh_ms` or `mgmt_crl_max_validity_s` is out of range |
| gateway | NOTICE | `mgmt_crl_source: loaded the CA's CRL number <n> (thisUpdate <t>, nextUpdate <t>, <n> revoked serial(s))` | A new CRL verified and replaced the held one (`<t>` is seconds since the epoch) |
| gateway | WARN | `mgmt_crl_source: the CRL was not loaded (<reason>); ...` | A fetch or read was refused for `<reason>` (one of the fourteen on `yuzu_gw_mgmt_crl_rejected_total`). Logged when the reason changes, not on every tick. With no CRL held, every stream is refused `revocation_unknown` until one loads; with one held, it stays in force until `nextUpdate` plus the grace |
| gateway | INFO | `mgmt_peer_pins: the certificate at <path> is readable again; the pinned key is unchanged` | A pin file that had failed is readable again with the key already pinned. No action. |
| gateway | NOTICE | `mgmt_peer_pins: the certificate at <path> changed; the new key is pinned` | The pin watcher picked up a rotated server leaf and set `yuzu_gw_mgmt_pin_rotated_timestamp_seconds`. Management streams made with the old leaf are refused from now on (`pin_mismatch`). |
| gateway | WARN | `certificate expiry refresh failed: <class>:<reason>; the expiry gauges keep their last values` | The expiry refresh on the pin watcher's tick raised. The pins are unaffected; the expiry and readable gauges stop updating until it succeeds. Not expected: collect the log line and report it. |
| gateway | WARN | `gateway grpc handler <Method> failed: class=<class> at <frame>` | A service handler raised, and the call was answered `INTERNAL` (13). The line names only the method, the exception class and the top stack frame, never a request, headers or the exception term. At most one line is written per second per node (`{yuzu_gw, grpc_runner_warn_interval_ms}`, default 1000, `0` logs every failure, an invalid value reads as 1000 silently and one above 3600000 as 3600000); a line that follows suppressed ones ends `(N similar failures not logged since the last line)`. The number of failed calls is not in the log: it is in the status the calls were answered with. |
| gateway | WARN | `gateway grpc: a <tag> message arrived for stream <id>, which had already ended; dropped` (or `gateway grpc: a process whose stream had already ended exited (<tag>)`) | A message for a stream that had already ended reached its connection: a handler's response frame or status, or the stream's deadline timer, that lost a race with the client resetting the stream. Expected now and then; harmless (the message is dropped). Cowboy used to write one such warning per stream, with the whole message (a response body); the gateway now writes at most one of each kind per second for the whole node (not per connection: a registration storm against a slow server ends one timed-out `Register` per agent connection, each with a late status, and wrote about 15,000 such lines at 25,000 agents when the limit was per connection), with the message's tag only, and a line that follows suppressed ones ends `(N similar line(s) not logged since the last)`, which counts every connection's. A steady stream of them on the management listener means the server is resetting many calls: check for a server restart or a mass cancel, and see the `max_cancel_stream_rate` note under "gRPC listeners"; on the agent listener during a reconnect storm it means agents are giving up on `Register` (see `yuzu_gw_upstream_permit_wait_seconds`). |
| gateway | INFO | `Upstream channel <name> connection <n> down (<word>); retrying in <ms> ms` | One of the channel's connections to the server went down or could not be opened; the channel reopens it after the delay (100 ms doubling to 5 s, with up to 20% jitter). `<word>` is a socket error such as `econnrefused` or `closed`, a TLS alert name, or `bad_tls_options`. A call made while no connection is up and none is connecting fails at once with the last such word (see [The upstream client](#the-upstream-client)); the circuit breaker counts it. One line per failed attempt, so a server that is down for a minute writes a line per connection every 5 to 6 s once the delay has reached its cap. Expected while the server restarts; a persistent TLS alert word means the certificate, the CA or the hostname is wrong (see the runbooks in [Gateway upstream peer authorization](server-admin.md#gateway-upstream-peer-authorization)). Read from the code, not run. |
| gateway | CRITICAL | `Refusing to start: the upstream channel configuration {yuzu_gw, upstream_client} is unusable (<Why>)` | `<Why>` names the shape of the first defect (`bad_client_config`, `bad_channel`, `bad_endpoint`, `bad_host`, `bad_socket_options`, or `{too_many_endpoints, Name, Count, 16}`: a channel with more than 16 endpoints), never a value. Fix that entry; the pre-flight in [Upgrading](upgrading.md#the-upstream-channel-moves-to-upstream_client--breaking) finds it offline. |
| gateway | CRITICAL | `Refusing to start: the upstream channel uses TLS (https) WITHOUT {verify,verify_peer} and a {cacertfile,...} of its own` | At least one `https` endpoint has no `verify_peer`, or no `cacertfile` / `cacerts` of its own (a missing CA means the operating system's CA store would be trusted). Add both to every `https` endpoint; `YUZU_GW_ALLOW_UNVERIFIED_UPSTREAM=1` is dev/CI only and makes the gateway log a warning at every boot. |
| gateway | CRITICAL | `Refusing to start: the upstream channel <name> lists both plaintext (http) and TLS (https) endpoints` | One channel mixes schemes, so some calls would travel unencrypted. Give the channel one scheme (two channels cannot help: only `default_channel` is called). No override. |
| gateway | crash report | `yuzu_gw_sup` fails to start with a child specification error | Two channels share a name, or a channel is named after a registered process (`yuzu_gw_registry`, say). Loud and fail-closed, but the text does not name the duplicate. Give every channel a unique name (seen in a probe; the boot guard does not check it). |
| gateway | ERROR | `Upstream channel <name>: the TLS client options cannot be used, so every connection fails: <file> ...`, `/readyz` 503 with `upstream_tls_files` false | A CA, certificate or key file named by an `https` endpoint is missing, unreadable, empty or holds no certificate or key. The line names the option and, except for a `keyfile`, the path. Create or fix the file; the channel finds it on its next attempt (within about 5 s, or up to about 2 minutes if `ssl` had cached an earlier version of the same file; see Certificates above) with no restart, and `/readyz` returns to 200 once a connection attempt fails for any other reason or succeeds. If the line says none of the files is at fault, check the other `ssl` options. A file that is a directory refuses boot instead. See [A CA, certificate or key file that is wrong](#a-ca-certificate-or-key-file-that-is-wrong). Covered by tests; not run against a live server. |
| gateway | INFO/metric | `Upstream channel <name> connection <n> down (<TLS alert word>)` repeating, and `yuzu_gw_upstream_tls_handshake_failures_total` rising | Certificates or the CA were replaced or expired after the connection opened: an open connection keeps the old material until it drops, then the reconnect presents the new files (after Erlang's `ssl` cache clears, about 2 minutes). Recovery takes the cache window plus up to 5.8 s of delay, plus the circuit breaker's open time if it tripped (up to 300 s, doubling). While the breaker is open the counter moves only at its probes. INFERRED from the code and the certificate probe, not run end to end. |
| gateway | metric | `yuzu_gw_upstream_rpc_errors_total{code="timeout"}` rising on every call, no channel log line, and `/readyz` 200 until the breaker opens | A blackhole peer: the server host or a VIP failed over without a FIN or RST. The gateway sends an HTTP/2 PING on each upstream connection every 45 s and closes the connection when two go unanswered, so a peer that stopped answering is noticed after about 90 s, after which the slot redials; it also sets `SO_KEEPALIVE` on the socket, with the operating system's default timers (the kernel alone would take about 15 minutes with default TCP retries). Until the PINGs give up, every call times out. INFERRED from the gun options in `yuzu_grpc_client_channel.erl`; not run against a true blackhole (an earlier observation of a peer that stopped answering saw the connection counted as up for the whole 35 s watched, inside the 90 s window). Restart the gateway early only if the server is confirmed healthy and reachable by another route; it redials at once (INFERRED), but agents behind it reconnect as described for #5183 above. The 45 s interval is not configurable and must stay above the server's 30 s floor for pings without data: a faster client keepalive is refused with GOAWAY `too_many_pings`. |
| gateway | metric | `yuzu_gw_upstream_rpc_errors_total{code="connection_lost"}` rising by a few, then recovery | An upstream connection closed (reset, or the server's end went away) or the server sent HTTP/2 GOAWAY (a server draining or restarting) with calls on it: those calls fail as `connection_lost` and the agents whose `Register` was among them retry. Since #5695 the breaker counts one lost connection once, however many calls it ended, so one dropped connection no longer opens it; and a connection that is going away is retired at the first call it refuses, its slot redialled at once (before, it kept being handed out for its 3 s closing window and every call on it failed and counted). Expected around a server restart. A count that keeps rising with the server up means connections keep dropping: look at the network path and the server's connection limits. |

Progress shows as `yuzu_agents_connected` (and `/health` `agents.online`)
ramping back, together with the gateway `Registration replay` INFO lines and
replay counters above. After a server-only restart shorter than 270 s (the 90 s
route lease plus the 180 s reaper grace) the directory rows are still live, so
the server lists the sessions for replay but does not count them under
`yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}`
and logs no `renew_leases ... unknown_session` warning for them: that counter
stays flat. It and its warning move only for ids the directory itself does not
know (rows tombstoned after a longer outage, or an old replica answering during
a rolling deploy), and stop once the agent is known again. How long the replay
takes depends on the gateway's upstream circuit breaker (derived from the code;
the rig runs under "Observed on a rig" below are the measured evidence).

- **Breaker closed.** The verdict arrives with the first agent heartbeat after
  the server is back, so the bound is up to one agent heartbeat interval (30 s
  by default), plus one gateway flush (1 s by default,
  `heartbeat_batch_interval_ms`), plus the agent's turn in the replay
  (see the table below). OBSERVED with 1 agent: after outages of 302 s to 402 s
  the verdict arrived 0.33 s to 0.67 s after the server was healthy, because the
  first flush carried the heartbeats buffered during the outage (rig runs E2b,
  E2c and F1); after a 12 s outage it arrived with the first agent heartbeat
  after T0, at T0 + 17.6 s (run E1).
- **Breaker open.** A verdict that arrives while the breaker is open is
  dropped and counted in `yuzu_gw_heartbeat_verdict_dropped_total{reason="circuit_open"}`.
  The replay then waits for the breaker to go half open, so recovery is bounded
  by the breaker's remaining backoff (capped at 30 s by default since #5695, 300 s on
  the builds the runs below used; `circuit_breaker_max_reset_timeout_ms`, see
  "Circuit breaker tuning" under Configuration), plus up to one heartbeat interval,
  plus one flush, plus the agent's turn in the replay. A
  long outage can open the breaker because other upstream calls the agent keeps
  retrying feed it. Wait: do not restart anything for this (the 58 s recovery
  in R2d and the recoveries in runs F3a (all agents online at T0 + 85.2 s) and
  F3b (T0 + 50.4 s) under "Observed on a rig" are this case; in F3a and F3b the agents came back through
  the breaker's own replay right after the probe closed the breaker, with no wait
  for a heartbeat. Since #5695 a breaker recovery replays nothing by itself: the
  first verdict after the probe closed the breaker starts the replay, one flush
  interval later when agents heartbeat every second or more often across the node,
  see "What starts a full replay" below). This applies to one agent too: in rig pass 4 (run H3, 1 agent,
  302 s outage) the breaker was open at the restart, the verdicts at T0 and the
  next two (30 s heartbeat cadence) were dropped, the breaker went half open and
  the next verdict closed it as the probe, and the agent was online at T0 + 86.7 s;
  in rig pass 5 (run J3, 1 agent, 300 s outage, breaker closed at the restart) it was
  online at T0 + 0.98 s. Wait for the breaker, do not restart. While the breaker is open the whole
  `/readyz` answer is 503, not only its `circuit_breaker` check (INFERRED from
  `yuzu_gw_health.erl`), so a load balancer that probes `/readyz` can take the
  node out of rotation for the open period; `/healthz` (liveness) is not
  affected.

**Several agents and a long outage: the breaker opened (OBSERVED, a normal
path).** On a rig with 10 or 30 agents behind one gateway, the circuit breaker
opened 72 s (10 agents, run F3a, 302 s outage) and 40 s (30 agents, run F3b, 152 s
outage) into a server outage, because the agents' own upstream calls (an
inventory report, for example) kept failing and each failure counts toward the
breaker. Every verdict that arrived after the server was back was dropped as
`circuit_open` (30 in F3a, 75 in F3b) until the breaker's half open probe
succeeded. In F3a the probes at the 10, 20, 40 and 80 s backoff steps failed
while the server was down and the 160 s probe succeeded, at T0 + 84.5 s; all 10
agents were online at T0 + 85.2 s. In F3b the probe succeeded at T0 + 49.1 s and
all 30 agents were online at T0 + 50.4 s. Recovery came from the breaker's own
replay (`trigger="breaker"` 1 in both runs; `trigger="heartbeat"` 0 in F3a), not
from the heartbeat verdict. With 1 agent the breaker stayed closed and the verdict
replay (`trigger="heartbeat"`) ran at T0 + 0.67 s (run F1). Whether the breaker is
open at the restart decides the wait, not the number of agents: rig pass 4 (build
`ab01f4f2f`) recovered 30 agents after a 12 s outage at T0 + 21.2 s and 45 agents
after a 150 s outage at T0 + 23.8 s with the breaker open, and the single agent
above at T0 + 86.7 s; rig pass 5 (build `e3cf6b38a`) recovered 45 agents after a
150 s outage at T0 + 29.5 s with the breaker open and 1 agent at T0 + 0.98 s with it
closed. The heartbeat flush
itself was accepted on the first flush after the server returned in these runs
(no `larger than max` line), so the buffer was not the cause of the wait.

- What you see: `yuzu_gw_heartbeat_verdict_dropped_total{reason="circuit_open"}`
  rising, WARN `Circuit breaker: OPEN (will probe in <ms>ms)` lines, and the
  `half_open -> closed (probe succeeded)` INFO line when it ends.
- Action: wait. Do not restart the gateway: a restart disconnects every agent the
  node holds.
- How long: the wait after the server is back is the remaining breaker backoff.
  The backoff doubles from 10 s up to `circuit_breaker_max_reset_timeout_ms`,
  30 s by default since #5695 (it was 300 s), so the wait is at most about 30 s plus
  one probe, plus the first heartbeat flush after it (the verdict that starts the
  replay, see below). The runs above used the old 300 s cap: the steps up to 160 s were
  observed (F3a). The rig used a failure threshold of 5 and a reset timeout of 10 s,
  the defaults.

**What starts a full replay (since #5695).** The runs above predate this: the
gateway then replayed every agent whenever the breaker closed, and whenever any
call succeeded after a failed one. That replayed the whole node to a server that
had lost nothing each time one upstream connection dropped (measured with the
scale suite's `upstream_conn_loss` case: 5,500 replayed registrations and 5,500
repeated `CONNECTED` notices for one reset connection at 5,500 agents). Now a
recovery replays nothing, and the server's heartbeat verdict decides:

- a verdict replays the sessions it names (`trigger="heartbeat"`);
- a verdict in which the server reports (`directory_unknown_session_count`) that its
  route directory does not know at least half of the heartbeats of the batch, and at
  least one session per 64 agents this node holds (at least 1, at most 16), or that
  the server marked truncated while reporting at least one such session, is evidence
  that the server lost its state: the gateway then replays every agent it holds
  (`trigger="server_lost_state"`, INFO line `Registration replay: the route directory
  does not know N of the M session(s) of a heartbeat batch; replaying every agent`).
  A session the directory knows but that the answering replica has no local entry or
  delivery path for is listed only so the gateway replays it. With several upstream
  servers that is routine, so it is not counted and never starts a full replay;
- no second full replay starts within 60 s of the end of the previous one (the
  named sessions are still replayed), so a server that keeps answering "unknown"
  costs at most one full replay a minute.

When the server's route directory has lost the sessions (a database wipe, for
example), every agent is unknown, so the first verdict that reaches the server
starts the full replay. A server restart with the database intact is different:
its sessions are known to the directory but have no local entry, so they are only
listed, and the gateway replays the listed ones (up to 4096 per verdict),
never every agent at once. Measured again in the scale suite's
`server_crash` case after that change (2026-12-10, three runs, 5,000 agents, one
32-core Linux host, a fake server that lists unknown sessions and never reports
directory-unknown ones, so recovery is by targeted replay only): the last of the
4,500 held sessions (of 5,000 agents; the other 500 were flapped and
reconnected on their own), on one gateway node, were replayed 34.8, 35.6 and
35.6 s after the new server started, 24 in flight, no full replay, no
`DISCONNECTED` lost. That is a little over one 30 s heartbeat interval (the
suite's agent heartbeat; the time is expected to scale with the interval the
agents are configured to use). The 13.2 s that stood here before came from a different
recovery path (a full replay of every session), so the two are not like for
like, and that path (`trigger="server_lost_state"`) was not exercised by this
run and has not been re-measured. The suite counts a session as recovered when
its replay reaches the server; it does not measure when a command can be
dispatched to it. The fake server has no Postgres, no command dispatch and one
replica, so the figure shows the gateway's replay path, not a real server's
recovery time. Multi-gateway behaviour is not measured.
Details: `docs/testing/gateway-scale-tests.md`.

The gateway-side counters move as follows: `yuzu_gw_registration_replay_triggered_total{trigger="heartbeat"}`
rises by one each time a verdict queued at least one agent,
`yuzu_gw_registration_replay_total` rises by one for every drip attempt, any
outcome (its HELP text reads `Total registration replay attempts by the drip, any outcome`),
and `yuzu_gw_registration_replay_queue_depth` rises, then returns to 0.

**Telling that the reconcile is not converging.** After a short server-only
restart (under 270 s) the server-side `unknown_session` counter stays flat even
when nothing is being replayed, so do not wait for it. The signal is
`yuzu_agents_connected` (or `agents.online`) not ramping back; the gateway
counters below say why. After a longer outage, a
`yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}`
that keeps rising well after the restart is a second sign. In either case, with
both the gateway and the server upgraded, read the new gateway counters:

- `yuzu_gw_heartbeat_verdict_dropped_total{reason}`. Operator action per reason
  (derived from the code; on a rig `circuit_open` was observed in R2d, F3a and
  F3b, and the other reasons by injected verdicts in run E6):
  - `not_local`: the server named sessions this node does not hold (they are
    never replayed). INFERRED: this happens when an agent left this node, or
    changed session, after its heartbeat was buffered and before the verdict was
    handled. No action; informational, with one exception: if it rises after a
    `Registration replay aborted: registry unavailable` WARN, those agents are
    not coming back through the replay (see that row above), and released agents
    need an agent service restart (see "Agent dependency" below). If it stays
    high while agents stay offline, look at agent reconnect churn
    (`yuzu_gw_heartbeat_rejected_total`, the agent log) rather than at the replay.
  - `circuit_open`: the upstream circuit breaker was open when the verdict
    arrived; the sessions are listed again by later heartbeats. Wait for the
    breaker (see the breaker rows above); do not restart.
  - `queue_full`: the replay queue is at `registration_replay_queue_max`, or the
    upstream client's mailbox held more than 100 messages when the heartbeat
    buffer would have cast the verdict to it (the buffer then skips the cast and
    logs one DEBUG line). The
    sessions are listed again by later heartbeats (INFERRED), so first wait and
    watch `yuzu_gw_registration_replay_queue_depth` fall. If it recurs at your
    normal fleet size, raise the key in the `yuzu_gw` section of `sys.config`
    and restart the gateway (the key is read at start). A gateway restart
    disconnects every agent it holds, so read "Upgrade day" above first.
  - `malformed`: an id the gateway could not use as a session id (not a binary
    of 1 to 64 bytes). Expected to stay at 0, because the server does not list
    over-length ids. Only the length is checked: ids that are not valid UTF-8 and
    are within 64 bytes were accepted as ordinary ids and counted `not_local`,
    not `malformed`, in the injected-verdict run E6, which also counted ids of 65
    and 100 bytes as `malformed`. No gateway-side action; a sustained non-zero count means the
    server and gateway disagree about the field, so collect the gateway debug
    line `Heartbeat verdict: N unknown session(s) listed, M malformed` and report
    it.
- `yuzu_gw_heartbeat_unknown_truncated_total`: the server listed more than
  4096 unknown sessions in one response. Sessions beyond the cap may be
  reported again by later heartbeats. No action; informational. It marks a
  recovery that needs more than one round (more than 4096 unknown sessions from
  one gateway in one batch), and the gateway logs a WARN
  `Heartbeat verdict truncated by the server`. The counter counts every
  occurrence, but the WARN is logged at most once per 60 s per heartbeat buffer
  process, and its text ends with `suppressed N`, the number of occurrences since
  the last WARN. The limit resets when the buffer process restarts, so the first
  WARN after a restart says `suppressed 0`. A recovery of several rounds
  therefore does not repeat the line every flush.
- `yuzu_gw_registration_replay_triggered_total{trigger="heartbeat"}`: rises by
  one each time a verdict queued at least one agent.
- `yuzu_gw_registration_replay_total`: rises for every replay attempt the drip
  makes, whatever started it and whatever the outcome. This is the evidence
  that replays are being sent. The three counters above staying at 0 while
  agents stay offline does not prove that no verdict reaches the replay: ids
  already queued, or replayed inside the guard window, are counted nowhere, so
  a verdict can arrive and move none of them. If `registration_replay_total`
  is also flat while agents stay offline, no replay is being sent (an older
  gateway, a response without the fields, or a breaker that stays open).

No shipped alert rule watches an `unknown_session` rate, on purpose.
`yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}`
has a low background rate and a post-restart baseline rise that must not page,
and a threshold that avoids that needs real fleet data (the comment above
`YuzuGatewayRouteUnreadable` in `docs/prometheus/yuzu-alerts.yml` gives this
reason). The gateway's `yuzu_gw_heartbeat_rejected_total{reason="unknown_session"}`
has no rule either; the same file states the reason only for the server counter.
Watch both on a dashboard after a server restart instead.

A replay the server answers with `accepted=false` is handled separately. The
server answers `accepted=false` for an enrollment outcome, for example an
admin-denied or not yet approved enrollment (also a rejected, expired or already
consumed token, an invalid token length, and an auto-approve failure). A replay
reaches that answer only when the agent is not already approved in the
enrollment store (for example after an enrollment-store reset or restore); INFERRED
from `gateway_service_impl.cpp`, which skips the enrollment checks for an agent
the store lists as approved. The gateway logs
`Registration replay: <agent> was not accepted by the server (<reason>); disconnecting so the agent follows its own registration path`
(the reason is the server's text, cut to 128 bytes, and no session id is
logged), disconnects that agent's process, and does not re-announce the
session. The agent then registers again by itself through the gateway and
follows its own outcome. The server counts an enrollment denial in
`yuzu_register_denied_total{source="gateway_proxy"}` and logs the refusal in its
own log. Operator action: check the enrollment queue, then restart a released
v0.13.0 or v0.14.0-rc6 agent that stays disconnected. Those builds were observed
to wedge only after a `NOT_FOUND` heartbeat rejection; the `accepted=false`
disconnect itself was not run, and the same wedge there is INFERRED (see "Agent
dependency" below). This disconnect has the shape tracked in #4629: nothing
checks that the process being disconnected still holds the replayed session.

The `accepted=false` disconnect is a new branch of this change. Before it, an
`accepted=false` answer to a replay took the same arm as an accepted one: the
gateway re-announced the session, and the server then refused that announcement
as an unknown session, so the agent stayed stranded without any signal
(INFERRED from `yuzu_gw_upstream.erl` on `dev`, where the replay's `{ok, Response}`
arm has no `accepted` check and the only disconnect is the superseded
`FAILED_PRECONDITION` arm, and from the server's unknown-session handling of a
`CONNECTED` in `gateway_service_impl.cpp`; neither was run). The disconnect makes
the strand visible and lets the agent follow its own registration path. Agents older than 0.15.0
that wedge after any disconnect still need the agent service restarted;
0.15.0 contains the #5183 fix.

**Replay failures feed the shared circuit breaker.** A failed `ProxyRegister`
during a verdict-driven drip calls the breaker's failure path like any other
`ProxyRegister`; a server answer of superseded or `accepted=false` counts as a
success. The breaker policy is unchanged, but verdict replays are a new source of
failures that count. With the default threshold of 5 consecutive failures and
20 ms spacing, a failing server can open the breaker within about 100 ms plus
the RPC time of five calls (INFERRED: arithmetic on the code and the defaults,
not measured). An open breaker gates `ProxyRegister` and `ProxyInventory`, holds
stream-status notifications in the pending store (see "Stream Status
Notification"; they used to be dropped) and makes the whole `/readyz` answer 503 `not_ready`, with
`circuit_breaker` false in its checks (`yuzu_gw_health.erl`, INFERRED; the
shipped guidance is that a load balancer probes `/readyz`, so an open breaker can
take the node out of rotation until it goes half open). A heartbeat flush never
feeds the breaker. If the breaker keeps reopening, look at the server: a
`half_open -> open (probe failed ...)` WARN with a transport reason in the accompanying
`Failed to notify stream status` line means the server is still failing, and
restarting the gateway does not help. A repeating `Upstream RPC NotifyStreamStatus
raised` line against a healthy server points at the gateway's own encoder, not
at the server: a restart does not help, and the runbook row says to fix the sender or the build first, because a rollback is itself a gateway restart and brings back the earlier behaviours.

One server-side cause of a reopening breaker applies right after a server-only
restart: when Postgres writes fail while directory reads
still succeed, the server refuses each replay `ProxyRegister` with
`UNAVAILABLE` (its adopt decision fails closed and is counted under
`yuzu_server_gateway_route_write_failed_total{op="renew_leases"}` or
`{op="reclaim_tombstoned_session"}`), so the replays open the breaker and other
upstream calls fail fast until writes recover (INFERRED from the code, not run).
Fix the Postgres write path; the replay resumes when the breaker closes.

**Replaying a session the server already knows.** A replay of a session the server
already holds as live (its directory row was just renewed, or, with no directory,
its own memory holds it) is answered without touching the session: placement is
kept, and the device-token revoke sweep, root-group add, agent-online event and
client-leaf signer are skipped, so a device token minted since is kept (#9199).
A replay that does not meet that condition (a reclaimed row, a re-enrolment with a
single-use token, or a replica that does not hold the session) still goes through
`register_agent`. That installs a fresh `AgentSession`, so the agent loses
its dispatch placement until its re-sent CONNECTED notification lands (the
`BatchHeartbeatResponse` comment in `gateway.proto` says the same), and it
revokes the agent's device tokens when a prior session exists and a device-token
store is wired (`agent_registry.cpp`, `register_agent`). INFERRED from the
code: no device-token store is wired in the production server today
(`set_device_token_store` has no production caller, so the pointer stays null
and the revoke is dormant), but the revoke becomes live the moment one is
wired. Two cases replay a session the server already knows:

- A verdict computed before a replay landed arrives after it. The guard stamp is
  taken when the replay is sent, and a stale verdict can arrive up to the 5 s
  flush deadline (read from the code: neither the flush nor the replay call passes a
  timeout, so the upstream client's default of 5000 ms applies) plus the replay
  RPC time later. Do not set `registration_replay_session_guard_ms` below 5000
  plus the expected replay RPC time; the default 10000 is safe (INFERRED).
- A double replay. A verdict replay runs first (the server has no prior session,
  so nothing is revoked), and a later full replay re-proxies the same sessions
  (a prior session now exists) once their guard window has passed (the walk of a
  full replay skips a session replayed within the window).

Neither case was observed on the rig. For a session the server holds as live,
both are now no-ops (#5244, #5649); the harm above applies to the replays that
take the full install.

**A full replay and the verdict drip.** A full replay started while a
verdict-seeded (targeted) drip runs is not dropped: it walks the registry after
the queued entries and skips the sessions inside the guard window, so each agent
is replayed once (unit test `breaker_replay_during_targeted_drip_walks_the_rest`).
A breaker recovery starts no replay at all since #5695, including when a targeted
replay is the half open probe that closes it. The consequence is under "Known
limits" below.

**What the reconcile promises, on one core replica.** Every session the server
reports unknown, and that the gateway still holds live, is queued for
the existing replay drip, and a heartbeat verdict does not queue it again within
the guard window (`registration_replay_session_guard_ms`, 10 s by default), with
no operator action. A listed agent is known to the server again (heartbeats acknowledged,
lease renewed, counted in `agents.online`) within the bound above: with the
breaker closed, one heartbeat interval plus one flush plus its drip position
times (ProxyRegister RPC time plus the spacing); with the breaker open, the
breaker's remaining backoff is added first. The change adds no new unbounded state: one pending entry per agent,
at most 4096 session ids of at most 64 bytes per flush, and a cap on verdict
appends (`registration_replay_queue_max`, 10000 by default). The cap bounds only
verdict appends: a full replay walks the registry in chunks of 500 and is not
capped (it is bounded by the number of agents the node holds), and while a chunk
of the walk drains, every verdict id for an agent not already queued may count
as `queue_full` once the queue is at its cap. The circuit breaker policy is unchanged, but there is one breaker per upstream endpoint (see
[Per-endpoint circuit breakers](#per-endpoint-circuit-breakers)). A replay failure counts toward the breaker of the
endpoint that answered that attempt. A replayed `ProxyRegister` is retried once on another closed endpoint, so one
replay can charge two breakers: the first endpoint for the failed attempt, then the second for the retry's result. A
failure with no endpoint to blame is charged to every endpoint the call was allowed to use.

**What it does not promise.**

- Completion inside a route lease. The route lease runs 90 s from the last
  heartbeat the previous server ingested. Agents whose turn in the drip comes
  after the remaining lease has run out get `503 no agent connected` for
  commands until their turn.
- Dispatch reachability after the session is adopted. Adopting restores the
  server's knowledge of the session (heartbeats acknowledged, lease renewed,
  `agents.online`). Dispatch placement converges when the agent's re-sent
  CONNECTED notification is delivered. That notification is held, not dropped,
  while 10 are in flight or the breaker is not closed, and is sent first in
  first out (#4632; INFERRED from the code, OBSERVED on a rig: 0 notifications dropped across five 1000-agent and two 2000-agent cold waves). It is still
  lost when the pending store is at its cap, that is, the held keys plus the key of a half open probe in flight have reached `notify_pending_max` (counted in
  `yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}`), when the
  server answers it with a request-fault status or it cannot be encoded
  (`yuzu_gw_upstream_notify_lost_total{reason="rejected"}`), when its worker
  dies without a result (`reason="crashed"`), and when the upstream client
  process or the gateway stops while it is held (`reason="shutdown"`; nothing is
  counted if the process is killed). A worker that fails with any other error
  no longer loses it: since #5695 the notification is held again at the head of
  the store and retried (before #5695 that failure lost it, uncounted). An agent
  affected that way stays acknowledged but unreachable for commands until its
  next reconnect. The dropped series is created at 0 at start, so a rise is
  visible. It has no agent label, so the affected agents cannot be identified
  from the metric. They recover at their next reconnect; to force it, restart
  the agent service (OBSERVED: a restart recovers any agent). A CONNECTED the server receives but
  refuses (`acknowledged=false`) does NOT move that gateway metric either. Since
  #5695 the gateway holds it and sends it again after a backoff while it still
  holds the session (counted in
  `yuzu_gw_upstream_notify_unacknowledged_total`; see "When the server does not
  record a notification"); an older gateway ignores `acknowledged=false` and does
  not retry. The server counts it under
  `yuzu_server_gateway_route_desync_total{op="notify_stream_status"}` with
  outcome `connected_unverified` (the directory read failed; a CONNECTED is never
  accepted unverified, whatever this replica holds locally) or `stale_connected_session` (the directory
  row or the local registry names a different session). The same holds for the
  `op="announce_connected"` refusals `session_held_by_other_agent` and the
  affinity pre-check `cluster_affinity_violation`, which answer
  `acknowledged=false`; the post-write `cluster_affinity_violation` arm answers
  `acknowledged=true` today (#5977), so the server does not count it as a
  refusal. On an older gateway recovery is the same: the agent's next
  reconnect. On a gateway with #5695 the resend is delivered once the server
  records it (a `connected_unverified` refusal clears when the directory reads
  again; a `stale_connected_session` refusal is definitive and is resent until
  the session ends).
- Correctness on several core replicas (see below).
- Any order beyond first-in, first-out in sorted session-id order. The gateway
  sorts the ids it keeps from one response, so each verdict's agents are queued
  in sorted session-id order (not the order the server listed them) and a later
  verdict is appended after the earlier ones. The gateway has no lease data to
  prioritise by.
- Recovery of a route row that the server's lease reaper tombstoned while the
  server stayed up (see "Known limits" at the end of this section).

**Observed on a rig.** Everything in this list was observed on a local rig and
is not reproducible from the repository (the raw logs are not published): runs
R1 to R6 used one real agent with the default auto-update setting; the later
runs in the table after this list used up to 30 agents behind one gateway. All
runs used one core replica, debug builds, gateway log level debug, one box, and
(except R6) plaintext on loopback. T0 is the moment the restarted server's
`/health` first returned 200. A statement marked INFERRED was read from the
code and was not seen in a run. The run labels (R, E and F) follow the local rig
notes. The run table, the test results and the not-tested list are in the
[evidence record](../security-reviews/gateway-heartbeat-verdict-replay-2026-10-04.md);
the raw rig logs are local only.

- **R1: server killed for about 10 s, then restarted (plaintext rig).** OBSERVED:
  the gateway logged the INFO line `Registration replay: heartbeat verdict named 1 session(s); queued 1, not local 0, already queued 0, within guard 0, queue full 0`
  (no session id), then at DEBUG `re-proxied <agent> (adopted session ...)`.
  The server logged `adopted presented session ... (store-confirmed=true)` and
  INFO `ProxyRegister succeeded` with the session id from before the restart.
  The replay came at T0 + 17.5 s, on the first agent heartbeat after T0.
  `/health` `agents.online` returned to 1, and a read-only single-target
  command returned a result within 1 s of that. The session id and the
  gateway-side agent process were the same as before; the agent did not
  reconnect. Over the next 71 s (two heartbeat cycles) every counter stayed
  unchanged (the `renew_leases` `unknown_session` count, the `heartbeat`
  replay trigger, the verdict-dropped counter and the connection-binding
  counters). The server's `renew_leases guard rejected` warning fired once, for
  the triggering heartbeat, and stopped. A baseline run of the same scenario on
  dev without this change, as a separate rig run: `agents.online` stayed 0 for
  about 280 s and the gateway never replayed.
- **R2: server down for 300 s, with the route row expired before the restart.**
  OBSERVED: the row had `cluster_id` and `gateway_node` set and `lease_until`
  in the past. The agent recovered with the same session id and the same
  process, and the lease advanced. The `renew_leases` `unknown_session` count
  stopped rising at 3. `yuzu_server_gateway_route_reap_total{outcome="ok"}`
  went from 0 to 1 at T0 + 300 s, with no reap INFO line (that line is printed
  only when something was reaped). INFERRED from the row state: the server path
  was the renew adopt, since the renew and the reclaim paths log the same
  `adopted presented session ... (store-confirmed=true)` line.
- **R2d: recovery after that outage took 58 s, not seconds.** OBSERVED: the gateway
  circuit breaker was open at T0 (the agent's inventory report retries every
  30 s had fed it during the outage, and its backoff had grown to 80 s), so the
  first two verdicts were dropped (`heartbeat verdict named 1 session(s) while the circuit is open; dropped`,
  `verdict_dropped{reason="circuit_open"}` at 2). The breaker went half open at
  T0 + 54 s, the next verdict queued the agent, and the replay RPC was the half
  open probe that closed the breaker. A repeat run in which the breaker never
  opened replayed at T0 + 4.2 s. INFERRED from the existing replay-on-recovery
  code: a breaker-opening outage was also recovered by the gateway before this
  change, through the same half open transition; this change adds the closed
  breaker case.
- **R2c: route row tombstoned, then the server killed for 10 s.** OBSERVED: replay
  at T0 + 17.5 s with the same signals, and the row repopulated with the same
  session. INFERRED: the reclaim path (a renew would match zero rows).
- **R5: Guaranteed State push.** OBSERVED: before the restart, a `full_sync` push
  returned 202 and the agent logged `Guardian: apply_rules ok (applied=1, failed=0, pending=0, full_sync=true, generation=2, total=1)`.
  After the recovery the same push produced the identical line 13 ms later
  (only baseline members are pushed, so a one-rule Baseline was deployed
  first). The earlier symptom of a push never delivered after a bounce was not
  reproduced.
- **R6: TLS.** OBSERVED on a separate rig: the first scenario above repeated with
  the server's default certificates and CA, gateway-to-server mutual TLS, the
  management listener on mutual TLS with the server certificate pin, and
  agent-to-gateway one-way TLS (with `--ca-cert`, then mutual TLS after CSR
  enrollment). The web UI was served over plain HTTP. Result: replay at
  T0 + 17.1 s, same session, same process, no reconnect, counters unchanged
  after convergence. The web UI over HTTPS was not tested.
- **E2a and an unplanned long outage: a stuck heartbeat batch (before the
  buffer change).** OBSERVED on a rig with an agent that had the Echo plugin
  (default plugin set), one core replica, before the heartbeat buffer change
  described under "Heartbeat Batching". Such an agent's heartbeats can carry a
  `fleet_snapshot_json` of 200 to 800 KB (this rig host, busy). At that time the
  buffer retained heartbeats on a failed flush capped by count only (10000), so a
  long server outage (about 150 s or more, INFERRED from the snapshot sizes; the
  runs below were 300 s and 15.6 minutes) left a retained batch larger than the
  server's gRPC receive limit of 4194304 bytes. In an unplanned outage of 15.6 minutes the retained batch reached
  24805137 bytes. After the server was back, every `BatchHeartbeat` failed with
  `Received message larger than max (... vs. 4194304)` and never drained: no
  verdict, no replay and no recovery until the gateway was restarted. In run E2a
  (a planned 300 s outage) the same thing happened: `agents.online` stayed 0 for
  the whole 420 s deadline plus 91 s of further observation, a command returned
  `503 no agent connected`, the route row was tombstoned, the replay counters did
  not move and the agent never reconnected. A 10 s outage with 30 agents behind
  one gateway (run E3c) failed the same way: the first flush after T0 was 28
  heartbeats, 20,035,889 bytes, and was rejected. This is existing buffer
  behaviour, not introduced by the verdict replay, but it disabled the recovery
  this section describes. The R runs above used an agent without the Echo plugin,
  so their heartbeats were small and did not meet it. After the buffer change
  (one entry per session, chunked flush, byte cap) the same scenarios recovered
  (runs F1 to F6 in the table below, at `990e57e48`), and the same sequence on a
  gateway built before the change failed again (control run F5). The runs are
  recorded in the
  [evidence record](../security-reviews/gateway-heartbeat-verdict-replay-2026-10-04.md)
  on its `Post-fix rig run:` line.
- **`yuzu_gw_upstream_notify_dropped_total`.** OBSERVED on gateways built
  before #4632: the metric has HELP and TYPE lines but no sample until a
  notification is first dropped, so an absent series meant no drops. A gateway
  with #4632 creates `reason="at_capacity"` and `reason="unknown"` at 0 at
  start (INFERRED from the code; `unknown` is the overflow bucket for an
  unexpected value and is not emitted today), so there an absent series means an older gateway, and 0 means nothing
  was lost at admission. Samples with `reason="circuit_open"` come only from an
  older gateway: the new one holds a notification that arrives while the
  breaker is not closed and no longer emits that reason.
- **Not tested:** 100 or more real agents (rig pass 6 ran 1000 to 5000 simulated agents, a load generator that answers no commands and sends no inventory, see the K rows of the table below), HA or several replicas, notify
  pressure, agents started with `--no-auto-update`, the `queue_full` and
  `malformed` verdict reasons produced by a real server (only injected verdicts
  were run, E6), a double replay, a verdict that arrives after a replay it
  predates, the registry-unavailable abort, a crash of the registry process, an
  `accepted=false` answer, a failing server feeding the breaker during a drip,
  TLS with the final code (R6 ran earlier), a gateway log level other than debug,
  a wait for the circuit breaker longer than the 160 s backoff step, a 300 s or
  longer outage with a closed breaker and several agents (the breaker opened in
  F3a, 10 agents and 302 s, and in F3b, 30 agents and 152 s), the commits after
  `e3cf6b38a` (the pending row cleanup on connection down with its grace, the
  per-connection pending index, the same-agent commit rule, the `UNAVAILABLE`
  answer for a superseded `Register` and the removal of a dead connection's rows
  by its index: eunit, dialyzer, Common Test and scratch probes only; rig pass 6 on `c518edd93`, which predates the removal by index and the superseded answer, observed the grace itself and the removal of a dead connection's rows after it, run K5), and hot loading the
  code into a running node (not a supported deployment path).

**Later runs: several agents and the buffer change.** OBSERVED on the same kind
of local rig (one box, plaintext, loopback, debug builds, one core replica, agent
build containing #5183). Runs E1 to E6 ran on gateway commit `848709698` (before
the heartbeat buffer change); runs F1 to F6 ran on `990e57e48` (with it); runs H1
to H7 (rig pass 4) ran on `ab01f4f2f` and runs J1 to J7 (rig pass 5) on
`e3cf6b38a`, both with the later review rounds' code up to those commits (rig pass
3, runs G1 to G5, is in the evidence record). The code after `e3cf6b38a` ran in a
recovery pass only in rig pass 6 on `c518edd93` (runs K0 to K7 of pass 6 in the
table, which include the nodelay commits); the other rig run on it is the
registration-rate investigation on `71ee2b02f` (runs K1 and K2 in the table, not a
recovery pass). The four review fix commits after `c518edd93` are not in any rig
build. T0 is the first `/health` 200 of the restarted server. "Default agents" means the
default plugin set with the Echo plugin loaded; "no Echo" means the Echo plugin was
removed so the heartbeat carried no snapshot.

| Run | Commit | Scenario | Observed |
|---|---|---|---|
| E1 | `848709698` | 1 default agent, server killed for a nominal 10 s | verdict at T0 + 17.6 s, same session, no reconnect (R1: T0 + 17.5 s) |
| E2a | `848709698` | 1 default agent, 300 s outage | FAIL, the stuck batch: 10 buffered heartbeats, 7,067,350 bytes, `larger than max`, never recovered in 420 s plus 91 s |
| E2b, E2c | `848709698` | 1 agent (E2b with no plugins loaded, E2c no Echo), 302 s and 402 s outages | recovered at T0 + 0.38 s and T0 + 0.33 s, same session and process, breaker closed |
| E2x | `848709698` | 1 default agent, unplanned 15.6 minute outage | breaker opened, breaker replay at T0 + 36 s, then the stuck batch (31 buffered, 24,805,137 bytes) until the gateway was restarted |
| E3a | `848709698` | 10 agents, no Echo, 10 s outage | last agent online at T0 + 17.9 s, one replay per agent, drip gap median 44 ms |
| E3b | `848709698` | 30 agents, no Echo, 10 s outage | last agent online at T0 + 17.6 s, drip gap median 43 ms, queue depth peak 15, gateway CPU peak 35% of one core, RSS 243 to 256 MB |
| E3c | `848709698` | 30 default agents, 10 s outage | FAIL, the stuck batch: first flush 28 heartbeats, 20,035,889 bytes, no recovery in 200 s plus 61 s |
| E4 | `848709698` | R2b state reproduced twice (partitions of 431 s and 411 s), then a recovery action | restarting only the agent re-armed the route row at +10.5 s with a new session; restarting only the gateway re-armed it at +14.2 s with a new session; commands worked throughout |
| E5 | `848709698` | crash and timeout variants with the crash report filter, 30 agents, release build | all seven markers counted 0 in three variants; the control with the filter removed had hits |
| E6 | `848709698` | injected verdicts, 30 agents | counters and log lines matched the documented reasons (details below) |
| F1 | `990e57e48` | 1 default agent, 402.5 s outage | verdict at T0 + 0.67 s, same session and process, no `larger than max` |
| F2 | `990e57e48` | 30 default agents, 12 s outage | first flush 20 heartbeats in 5 chunks, last agent online at T0 + 17.7 s, same sessions |
| F3a | `990e57e48` | 10 default agents, 302 s outage | breaker opened 72 s into the outage, verdicts dropped as `circuit_open`, recovery by the breaker replay at T0 + 84.5 s |
| F3b | `990e57e48` | 30 default agents, 152 s outage | breaker opened 40 s into the outage, 30 heartbeats flushed in 9 chunks, recovery by the breaker replay, all online at T0 + 50.4 s |
| F4 | `990e57e48` | `max_heartbeat_buffer_bytes` at the 1048576 minimum, 5 default agents, 121.5 s outage | `snapshot_evicted` 23 at T0, agents recovered at T0 + 1.1 s |
| F5 | `848709698` gateway, `990e57e48` server and agent builds | control: 1 default agent, 302 s outage | FAIL as before: 504 `larger than max` lines, 21,629,287 bytes buffered, no recovery |
| F6 | `990e57e48` | 10 minute steady state after F1 | no WARN or ERROR, counters flat, gateway mean 2.5% of one core |
| H1 | `ab01f4f2f` | 30 default agents, 12 s outage | breaker open at the restart, verdicts dropped as `circuit_open`, all 30 online at T0 + 21.2 s, same sessions and processes, cap counter 0 |
| H2 | `ab01f4f2f` | 45 default agents, 150 s outage | first drain 35 heartbeats in 8 chunks, then 10 in 3, 0 drops, all 45 online at T0 + 23.8 s (breaker open, 45 re-proxied in 1.87 s) |
| H3 | `ab01f4f2f` | 1 default agent, 302 s outage | breaker open at the restart, verdicts dropped three times, the next verdict closed it as the probe, online at T0 + 86.7 s, same session, no reconnect |
| H4 | `ab01f4f2f` | bad heartbeats from a probe agent (5 MiB tag, 600 tags, invalid UTF-8, 10 in a row) | all 29 acknowledged, `heartbeat_oversize` 8, `heartbeat_invalid` 5, buffer process not restarted, route row kept renewing |
| H5 | `ab01f4f2f` | session cap, default 8 and a cap of 2 | 9th distinct agent refused `UNAVAILABLE`, the same id accepted, no leaked slot, 3 refusals counted for each cap value |
| H6 | `ab01f4f2f` | router timeout clamp and crash redaction | 99999 clamped to 3600 s, non-positive took the 300 s default, forced router and buffer crashes left 0 marker hits |
| H7 | `ab01f4f2f` | 5 minute steady state after H3 | WARN 0, ERROR 0, only the upstream RPC counts changed |
| J1 | `e3cf6b38a` | 30 default agents: cold start through the reservation path, then a 12 s outage | cold start: all 30 registered in 7.5 s, 0 refused; outage (breaker closed): all online at T0 + 16.1 s, same sessions and processes |
| J2 | `e3cf6b38a` | 45 default agents, 150 s outage | 3 chunks then 2, 0 drops, breaker open, all 45 online at T0 + 29.5 s |
| J3 | `e3cf6b38a` | 1 default agent, 300 s outage | breaker closed at the restart, online at T0 + 0.98 s, same session and process |
| J4 | `e3cf6b38a` | gateway kill -9 three times with 20 agents | every agent re-registered in every gateway life in the second variant (20 of 20, 60 registrations), 0 refused, 0 stale rows |
| J5 | `e3cf6b38a` (control: `ab01f4f2f` gateway) | session cap, same-id supersede, 200 concurrent Registers with distinct ids on one connection | 8 admitted, 192 refused, 8 reached the server; control on the previous code let 153 to 157 through per run |
| J6 | `e3cf6b38a` | tag bound probe (5 MiB invalid value, 6 x 50 KiB, one 40 KiB tag) | `heartbeat_oversize` +2, `heartbeat_invalid` +0, the 40 KiB tag kept, buffer not restarted |
| J7 | `e3cf6b38a` | 5 minute steady state after J3 | gateway WARN 0, ERROR 0, 0 flush errors |
| K1 | `71ee2b02f` | registration rate, C++ clients with the agents' 30 s deadline, real-size `Register` (9,054 bytes), stock gateway and gateway with nodelay set kernel-wide, real server, loopback | stock: each upstream call 41 to 43 ms, about 24 per second per gateway; 1000 agents 703 registered and 297 hit the deadline; 2000 agents all registered after 776 s (85 s ideal), 5.9 attempts per agent. With nodelay: 2000 agents in 3.8 s and 5000 in 10.2 s, 0 retries. Stock 5000 not run. Not a recovery pass |
| K2 | `71ee2b02f` | probe client: 40 concurrent `Register` calls of 256 KiB on one connection (the earlier J5 b2 case), Erlang HTTP/2 client and a C++ client | the 2 per second of J5 b2 came from the Erlang client's flow-control window update coalescing (500 ms by default), a measurement artefact; the C++ client sent the same 40 x 256 KiB in 91 ms through the same gateway |
| K0 (pass 6) | `c518edd93` | nodelay on the stock configuration (no nodelay setting in `sys.config`) | start log `Upstream channel default_channel: TCP_NODELAY on`; the upstream client socket reported `{nodelay,true}` after the first agent registered |
| K1 to K3 (pass 6) | `c518edd93` | cold-start bursts of 1000, 2000 and 5000 simulated agents (a load generator: one connection per agent, the real 9,054 byte `Register`, the 30 s deadline; it answers no commands and sends no inventory), stock gateway, shipped nodelay | 1000 agents: all registered in 1.89, 2.11 and 2.09 s (three runs), 0 deadline failures, 1.0 `ProxyRegister` per agent; 2000 agents 4.16 s; 5000 agents 12.08 s; 0 failures, WARN 0, ERROR 0 in every run |
| K1-control (pass 6) | `c518edd93` | the 1000 agent load with `upstream_tcp_nodelay` set to `false` | 703 registered inside the deadline and 297 hit it (the same count as the stock run on `71ee2b02f`), 1297 attempts, last agent at 55.5 s |
| K4a to K4d (pass 6) | `c518edd93` | real agents (Echo plugin loaded): 30 agents and a 12 s outage; 45 agents and 150 s; 1 agent and 300 s (plus an open-breaker variant); 20 agents and three gateway kill -9 | K4a all 30 online at T0 + 15.5 s, same sessions; K4b breaker open, all 45 online at T0 + 17.3 s, 0 buffer drops; K4c online at T0 + 0.98 s (breaker closed), K4c2 at T0 + 52.9 s (breaker open); K4d 20 of 20 re-registered in every gateway life (12 to 13 s), 0 refused, 0 stale pending rows |
| K5 (pass 6) | `c518edd93` | grace of a closed connection's pending rows, probe client | default grace: a `Subscribe` on a new connection accepted, rows 2 at +10 s and 0 at +17 s, a late `Subscribe` refused; with `dead_connection_grace_ms` 2000 the rows were gone by +3.7 s. The refusal reached the probe as status 2 (the previous transport; the current layer answers `UNAVAILABLE`, 14) |
| K6 (pass 6) | `c518edd93` | server-only restart with 1000 and 2000 simulated agents that heartbeat and hold a `Subscribe` (the load generator) | 1000 agents all back at T0 + 22.7 to 23.3 s (10 s and 60 s outages), 2000 agents at T0 + 46.1 s; breaker closed throughout (the generator sends no inventory), 0 drops, original session ids kept |
| K7 (pass 6) | `c518edd93` | 5 minute steady state after K4c, 1 real agent | WARN 0, ERROR 0, 0 flush errors |

The K0 to K7 rows marked pass 6 are one run set (the evidence record's "Rig pass 6" has the full figures and caveats); the unmarked K1 and K2 above are the earlier investigation on a different commit. All pass 6 runs were loopback, plaintext, one core replica, a debug-built C++ server and PostgreSQL with fsync off, on a shared box.

Details of what these runs showed:

- **Chunk sizes.** The largest chunk observed was 3,142,583 bytes (F3b, 4
  heartbeats; F3a: 3,139,857 bytes), against the packing limit of 3 MiB
  (3,145,728 bytes) and the server's receive limit of 4,194,304 bytes. These
  figures come from a local trace inside the gateway node that recorded the exact
  encoded size of every chunk; chunk bytes are in no log line and no metric.
- **Log level.** `Flushed N heartbeats in M chunk(s)` is INFO only when M is
  greater than 1 (F2: 20 heartbeats in 5 chunks; F3b: 30 in 9). A one chunk flush
  is DEBUG, so at the default log level a normal flush leaves no line.
- **Byte cap at the minimum (F4).** With `max_heartbeat_buffer_bytes` at 1048576
  and 5 agents, `snapshot_evicted` rose to 23 during the outage and kept rising
  after the server was back (23 to 29 over 90 s, at the agents' 30 s heartbeat
  instants), because two snapshot-bearing heartbeats of about 0.8 MB landing in
  the same 1 s flush window exceed that cap. Do not set the cap below a few MiB.
  At the default 64 MiB `buffer_dropped` stayed 0 in F1, F2, F3a, F3b and F6; a
  backlog that reaches the default cap was not run (the largest estimated buffer
  was 24.2 MB).
- **Steady state (F6).** After recovery, over 10 minutes with one agent: gateway
  log WARN 0 and ERROR 0, 21 flushes of one heartbeat, every counter unchanged
  (`coalesced_total` 12, `buffer_dropped` 0, `replay_total` 1), gateway CPU mean
  2.5% of one core (maximum 15%) and RSS 235 to 248 MB, server CPU mean 0.4%.
- **Recovery cost (E3b, F2, F3b).** With 30 agents, the drip re-proxied one agent
  about every 42 to 43 ms (median); gateway CPU peaked at 35% to 42% of one core
  and RSS reached 243 to 325 MB across these runs (the chunk tracer adds some CPU
  in F3b). The last agents came back at about T0 + 17.6 s to 17.7 s in the 12 s
  outage runs because an agent is named only when its own 30 s heartbeat arrives.
- **Crash redaction (E5).** In a release build with 30 agents, a crash of the
  upstream client with a call queued, a crash of three per-agent processes and a
  35 s suspension of the upstream client each left 0 occurrences of the real
  enrollment token, `BEGIN CERTIFICATE`, `BEGIN CERTIFICATE REQUEST`,
  `enrollment_token`, `csr_pem`, `machine_certificate` and a synthetic canary in
  the gateway log; with the filter removed at run time the upstream crash
  produced 3 of each. The plaintext rig's registrations had empty certificate and
  CSR fields, so synthetic canary values stood in for them, and the per-agent
  crash variant gave 0 hits also without the filter, so it does not test the
  filter. A crash of the registry process was not tested.
- **Injected verdicts (E6).** A forwarder on the server to gateway leg replaced
  one empty `BatchHeartbeatResponse` per stage. 4100 listed ids produced
  `named 4096 session(s)` (the 4 beyond the cap are neither queued nor counted)
  and, with the truncated flag set, one WARN `Heartbeat verdict truncated by the
  server` and `unknown_truncated_total` +1. Ids over 64 bytes (65 and 100) were
  counted `malformed` (+2). Ids that were not valid UTF-8 but within 64 bytes
  were counted `not_local`, not `malformed`. With
  `registration_replay_queue_max` 5 and one verdict naming 30 real sessions: 5
  queued, `queue_full` +25. All 30 agents stayed online in every stage. The
  forwarder only touched responses without unknown ids, so the injections landed
  on an otherwise healthy upstream.

**Load and convergence bounds.** This paragraph and the next two describe the
replay drip as it was before #5695 and the runs made on it. Since #5695 a full
replay walks the agents table in chunks of 500 and replays up to 24 agents at once
under permits, so the period per agent is the call time divided by 24. Measured
with a mocked server (no network, no notifications, one laptop): 5,000 agents
replayed in 4.5 s at 20 ms per call and 10.7 s at 50 ms, against 217 s and 365 s
for the drip on the same harness with its default 20 ms spacing (OBSERVED, #5695).
The drip sent one ProxyRegister at a time.
The period per agent is the ProxyRegister RPC time plus the spacing
(`registration_replay_spacing_ms`, 20 ms by default) plus scheduling. The
figures below are arithmetic on those constants, not measurements: the
largest real-agent runs of the replay drip were 30 agents (runs E3b, F2 and F3b
under "Observed on a rig", drip gap median 42 to 43 ms per agent with the default
20 ms spacing; rig pass 6 later ran the drip at 1000 and 2000 simulated agents
from a load generator, run K6, see "Replay recovery at fleet scale" below; the
heartbeat connection-binding soak with 27 agents, recorded in
[its evidence record](../security-reviews/gateway-heartbeat-connection-binding-2026-10-03.md),
did not exercise the replay drip), and the fleet-scale measurement is
tracked in #5313.

| ProxyRegister RPC time | Drip rate | 1,000 agents | 10,000 agents |
|---|---|---|---|
| 5 ms | 40 per second | 25 s | 250 s |
| 20 ms | 25 per second | 40 s | 400 s |
| 100 ms | 8.3 per second | 120 s | 1200 s |

The drip can also wait for a free stream-status notification slot, but now only
when 10 notifications were already in flight before the replay armed, or when a
half open probe took the tenth slot (the notification drain keeps one slot free
while a replay is active), so these rates remain ceilings. The first verdict lists the agents that heartbeated
in the first flush window, so synchronized heartbeats list more agents at
once. Spacing is the gateway's only lever; the RPC time is the server's. A
drain that runs past 270 s after the last heartbeat the previous server ingested (the
route lease of 90 s plus the reaper's 180 s grace) makes their route rows
eligible for the server's lease reaper, which runs about every 5 minutes
(#4627; read from the server code and the ADR). The same 90 s lease plus
180 s grace (270 s) is the horizon for a Postgres outage: heartbeats cannot
renew leases while the directory is unreadable or unwritable, and the
`YuzuGatewayRouteWriteFailed` alert pages 5 to 10 minutes after onset, so the
rows can already be tombstoned when you are paged. Recovery is automatic: the
renewal shortfall shows up as `renew_leases` `unknown_session`, which lists the
sessions and triggers the gateway replay; expect a spike of that counter and do
not restart anything.

**Registration rate per gateway.** Every `ProxyRegister` goes through the one
`yuzu_gw_upstream` process, one call at a time (the measurements below were taken
when the channel was one HTTP/2 connection; see the update after the table), so the time of one upstream call sets how many agents a gateway can
register per second. OBSERVED on a rig, on gateway commit `71ee2b02f` (which does
not have the `upstream_tcp_nodelay` change; loopback, one box, debug-built
server, plaintext, a C++ client with the agents' 30 s `Register` deadline and
retry backoff; the request was a real `RegisterRequest` of 9,054 bytes, captured
from a running agent through the gateway): each upstream call took about 41 to
43 ms for any request under about 64 KiB, which caps a stock gateway at about 24
registrations per second whatever the concurrency. The cause is INFERRED from
switching nodelay on and off at three places (no packet capture was taken):
Nagle's algorithm on the gateway-to-server socket meets the server's delayed
ACK, because the HTTP/2 client library the gateway then used did not set TCP_NODELAY.
The server's own handler time for a real-size `Register` was 1 to 2 ms, new
enrollment included (derived from client-side latency, the server has no such
metric). Bursts of simultaneous registrations, one connection per agent:

| Agents | Stock gateway (before the change) | With nodelay (kernel-wide setting, earlier measurement) | Shipped setting, no override (rig pass 6, `c518edd93`) |
|---|---|---|---|
| 1000, one burst | 703 registered inside the 30 s deadline, 297 hit it | not run | all registered, last at 1.89 s (three runs: 1.89, 2.11 and 2.09 s), 0 deadline failures; the same load with `upstream_tcp_nodelay` set to `false`: 703 registered, 297 hit the deadline, last agent at 55.5 s |
| 2000, one burst, agents retry | all registered after 776 s (85 s ideal), 5.9 attempts per agent | 3.8 s, 0 retries | 4.16 s, 0 failures, 2000 attempts |
| 5000, one burst, agents retry | not run | 10.2 s, 0 retries | 12.08 s, 0 failures, 5000 attempts |

The "With nodelay" column was measured with the equivalent kernel-wide setting
(`inet_default_connect_options` with `{nodelay, true}`) in the gateway's
`sys.config`, not with `upstream_tcp_nodelay`, on the earlier commit; it is kept
as it was recorded. The last column is the shipped mechanism: OBSERVED in rig pass
6 on `c518edd93`, with no nodelay setting in `sys.config` (the default `true`; the
start log and the socket confirmed it, run K0), and the clients were simulated
agents from a load generator (one connection per agent, the real 9,054 byte
`Register`, the 30 s deadline and the agents' retry backoff), not real agents. It
was loopback, a debug-built server, PostgreSQL with fsync off, on a box shared
with other sessions (the 5000 agent run peaked at 597% gateway CPU). A stock
5000-agent burst (with the key off) was not run. The per-endpoint `socket_options`
setting that the key applies was also measured earlier by writing it into the
channel declaration by hand, on `71ee2b02f` and against an in-VM fake upstream
only: 40 concurrent real-size registrations took 1,665 ms stock and 43 ms with it,
and a serial call 42 ms and 1 ms.

**Update (2026-10-11): the upstream client was replaced.** The runs above used grpcbox
as the upstream client, which held one HTTP/2 connection (the new client's default too), and the K0 start log line
`Upstream channel default_channel: TCP_NODELAY on` came from the code that restarted that
channel. Neither exists now: the client is `yuzu_grpc_client` over gun with a channel of
`pool_size` connections per endpoint (default 1, as before; see [The upstream client](#the-upstream-client)),
TCP_NODELAY is set when each connection is opened, and the gateway logs no line about it.
Since #5695 the calls of registration run in parallel under permits (48, of which
replays at most 24), so the rate is the permits divided by the call time; a larger
pool raises the stream ceiling the permits must stay under, not the rate itself. The rate figures above were not
re-measured with the new client. A single measurement on a live stack with TLS, reported by
the author of the change and not repeated on the rig, put the `ProxyRegister` mean at
about 3 ms with nodelay on and about 45 ms with it off.

Three consequences. First, the agents give up on a `Register` after 30 s, and 24
per second times 30 s is about 700, so a simultaneous burst of more than about
700 agents on a stock gateway could not complete in one attempt (OBSERVED on the
1000-agent run). Second, a call the agent has abandoned stays queued in the
upstream process and is still executed: in the 2000-agent stock run the server
executed every one of the 11,712 attempts, and the queue filled with abandoned
work (the process mailbox held 988 messages one second into the 1000-agent burst
and drained at 24 per second). Third, the replay drip's spacing
(`registration_replay_spacing_ms`, 20 ms by default) was never the limit on a
stock gateway: each call took about 43 ms, so the call time set the pace. With
nodelay a call takes 1 to 2 ms, so the spacing becomes the pace of the drip
(INFERRED from the code and the figures above; the next paragraph has the
measured replay at 1000 and 2000 simulated agents, and the 5 ms row of the table
under "Load and convergence bounds" is the arithmetic). Not measured: a replay of
5000 sessions through the drip, TLS (the certificate request adds about 1
KiB to each `Register`), a non-loopback network (its round trip adds to each
call), a stock 5000-agent burst, and the effect of a registration storm on
inventory traffic (it runs through the same process) and on heartbeat batches
(INFERRED from the code: they call the channel directly, not through the process).

**Replay recovery at fleet scale.** OBSERVED in rig pass 6 on `c518edd93`
(loopback, one box shared with other sessions, a debug-built server,
PostgreSQL with fsync off, plaintext; the agents were simulated by a load
generator that heartbeats and holds a `Subscribe` open but answers no commands and
sends no inventory): after a server-only restart (kill -9 of the server, outages of
10 s and 60 s), 1000 simulated agents were all back 22.7 to 23.3 s after the
restarted server's first `/health` 200, and 2000 agents 46.1 s. Recovery was
linear in the agent count at about 22.5 ms per agent, which is the replay
spacing (20 ms by default) plus about 2 ms per upstream call: with the Nagle delay
gone, the drip sets the pace, not the upstream call. All sessions were re-adopted
under their original session ids, with 0 `circuit_open` or `queue_full` verdict
drops and 0 buffer drops. For 5000 agents the same rate gives about 115 s;
that is arithmetic on the observed rate, not a measurement (K6 at 5000 agents was
not run). The breaker stayed closed in these runs because the generator sends no
inventory, so nothing fed it; the open-breaker recovery was measured only with
real agents, at 45 agents or fewer (45 agents back at T0 + 17.3 s with the
breaker open, run K4b). A real fleet adds inventory, snapshots and a non-loopback
round trip to each call, none of which was measured at this scale. Spacing is the
operator's lever (`registration_replay_spacing_ms`); each agent costs the spacing
plus the call.

| Symptom | What you see | Cause | Action |
|---|---|---|---|
| Agents slow to come back after a server restart on a large fleet | The server log shows more than one `[gateway] ProxyRegister succeeded` line per agent; agents give up on a `Register` after 30 s; `yuzu_gw_upstream_rpc_duration_ms` for the `register` rpc name has a high mean | Before the `upstream_tcp_nodelay` change, the 43 ms per-`Register` Nagle delay (OBSERVED on a rig, see above); otherwise a slow server: the register pool (48) drains at 48 divided by the server's answer time | Confirm `upstream_tcp_nodelay` is not `false` in the `yuzu_gw` section of `sys.config` (and that no endpoint has a hand-set `{nodelay, false}`); check the server's `ProxyRegister` latency and `yuzu_gw_upstream_permits_waiting{class="register"}`. A slow server shows as `yuzu_gw_upstream_slow` 1 and a duty cycle near 1; see "Slow server" below |
| Registrations are being refused or abandoned while the gateway is busy | `yuzu_gw_upstream_permit_refused_total{class="register"}` rises (`queue_full`, `wait_too_long` or `deadline`), with `yuzu_gw_upstream_calls_dropped_total{rpc_name="register"}` for the deadline case; agents log `UNAVAILABLE` and retry | Every register permit is held and the wait queue is full or too long to serve the request in time, or a request's deadline passed while it waited; nothing is sent for it, so no server session is created for a request nobody waits for | Look at the cause (a slow server `ProxyRegister`, a restart herd; see the table above). The refused agents retry; a sustained `wait_too_long` while the server answers at its usual speed can also mean agents of an earlier release, which first return after 1 to 3 s instead of waiting as they are told: upgrade them. Otherwise a sustained `queue_full` or `wait_too_long` with a healthy server points at raising `upstream_register_concurrency` together with the server's stream limit (see "Upstream call permits"; keep the channel's `pool_size` at 1, see "Several connections per channel") |

**Slow server.** A gateway reaches the server through lanes of bounded capacity, and
"slow" is defined from how often those lanes are full, not from a latency figure.

- A lane is *saturated* at an instant when work is waiting on it or would be refused. There are
  three. `permits` (`serial` before #5695): a live `Register` or inventory report waits for a
  permit, because every permit of its pool is held (a replay waiting for one does not count; it
  waits behind live registrations by design). `notify`: every
  stream-status notification slot is held (10), so the next notification waits in the held store
  until a slot frees (it is dropped, `yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}`,
  only when the held store itself is full). `guardian`: all 50 Guardian forward slots are held
  (the full limit, not a drain window the gateway has lowered; see
  [Guardian forward hold](#guardian-forward-hold)). A Guardian forward that finds
  no free slot waits in the hold store; it is not dropped.
- *Backpressure* is present at an instant when at least one lane is saturated. The *duty cycle* is
  the share of a window during which it was present, 0 to 1.
- A *slow server*, as one gateway sees it, is a duty cycle of **0.5 or more over the last 60 s**
  (`yuzu_gw_upstream_slow` is 1): for at least half of the last minute, work waited on the server
  or was refused because it answered slower than work arrived. Exactly 0.5 counts. The window is 60
  one-second buckets, and until the gateway has run for a minute the missing seconds count as not
  saturated, so after a start the figure can only read low.

| To see | Query |
|---|---|
| This gateway's duty cycle over any window | `rate(yuzu_gw_upstream_backpressure_seconds_total[5m])` |
| The same over the last 60 s, and the flag | `yuzu_gw_upstream_backpressure_duty_cycle`, `yuzu_gw_upstream_slow` |
| Which lane | `rate(yuzu_gw_upstream_lane_saturated_seconds_total[5m])` by `lane`. The lanes overlap: never add them |
| The server or its database, not one gateway | `avg(yuzu_gw_upstream_slow)` across the gateways. Near 1 means every gateway sees it; one gateway at 1 among many at 0 points at that gateway or its path |
| Slow, or just a lot of work | `histogram_quantile(0.5, sum by (le) (rate(yuzu_gw_upstream_rpc_duration_ms_bucket{rpc_name="register"}[5m])))` beside the duty cycle |

How it is measured: a process in the gateway samples the lanes every 100 ms. It reads the
published counts of the upstream process and of the permit regulator without calling them, credits each sample with the time until the next, and credits one step at most 1 s, so a
stalled VM does not credit a minute. It is a sampled estimate with a resolution of 100 ms: a state
that begins and ends between two samples is missed.

What it does not tell apart, and does not do:

- A server that answers slowly, and more work than the permits drain at a healthy server's pace
  (every agent of a restarted fleet registering at once), both read as a slow server: the server's
  service rate is below the rate work arrives, which is the thing measured. The latency histogram in
  the table says which it was.
- It is one figure for the gateway, not one per upstream endpoint. With several servers behind a
  channel it does not say which server is slow; per-endpoint breaker state is exported, see
  [Per-endpoint circuit breakers](#per-endpoint-circuit-breakers).
- It does not change what the gateway does. The breaker still counts only failed calls, so a
  server that answers every call in 3 to 5 s never opens it; this is how that case is seen. What
  the gateway should do about it is open (#5681).
- A slow server is not a readiness input. The `/readyz` `circuit_breaker` check reads the breaker
  state the `yuzu_gw_upstream` process publishes at each breaker transition, without a call into
  that process, so it answers at once while the process is inside a slow RPC: a closed breaker
  reads `true`, and a slow server alone does not turn `/readyz` 503 (#5680). Before this, the
  check called the process, waited out its 5 s timeout behind the RPC in progress and reported
  `circuit_breaker` false with the breaker closed. Covered by a unit test against a mocked server
  whose RPC does not return (`circuit_breaker` true within the test's 2 s bound; the old check
  answered false after 5 s), not run against a live server.
- One alert ships: `YuzuGatewayUpstreamSlow` (warning) fires when `yuzu_gw_upstream_slow` has been 1
  for 5 minutes, per gateway, so with many gateways behind one slow server they fire together and
  its alert name should be grouped in Alertmanager. The threshold and window are initial values,
  to be tuned on a real deployment.
- Covered by unit tests against a mocked server whose RPC does not return and against synthetic
  samples; not run against a live server.

**Several core replicas.** The verdict and replay reconcile is correct and
bounded on one core replica. A second server replica is not supported, and the
safe-to-scale gate is not lifted (see
[ADR-2002](../adr/2002-high-availability-architecture.md), section 7,
"Decided 2026-11-04", and section 7g).

What the server now does on any replica (ADR-2002 section 7g, Update 2026-12-02,
awaiting the project lead's ratification): a `ProxyRegister` replay of a session the
replica already holds as live is a no-op that keeps placement, and a
`BatchHeartbeat` lists a session that the replica holds but cannot deliver to, so the
gateway replays it. The gateway's verdict trigger for a full replay is the response's
`directory_unknown_session_count` (the route directory does not know the session), not
the number of ids listed; a count above zero is necessary but not sufficient (the
listing must be truncated or the count must reach half the batch and a floor, and a
cooldown applies), and the gateway has two other triggers, loss of its held
notifications and a manual one. The count is used because a replica that merely lacks a local entry lists a
session the directory knows (#9214).

What is still open with several upstream servers (a channel with several endpoints, or
`pool_size` above 1 behind a layer-4 VIP, which the gateway warns about at boot):

- The channel picks a connection per call, so the replay, the re-announced
  `NotifyStreamStatus` and the verdict can each reach a different replica.
  Convergence is therefore probabilistic, not bounded, and the per-session guard
  bounds the replay rate but not the number of rounds. The server's counters
  `yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}`
  and `{op="batch_heartbeat",outcome="replay_no_delivery_path"}` are the two signals
  that read zero once the reconcile has settled on a replica. Read them together:
  `replay_no_delivery_path` can rise while `unknown_session` stays at zero, and
  `unknown_session` also rises for benign reasons (for example after a database outage
  longer than the lease plus grace, until agents re-announce; see
  [the metrics reference](metrics.md)). No alert rule is written for a slow or non-converging
  recovery (the alert on a large drop in connected agents is a different signal), so during a lab run watch `yuzu_agents_connected` and
  `yuzu_gw_registration_replay_total` by hand.
- Measured once, in a lab: on one two-replica rig with 20 agents on one host, over 9
  runs the last rise of `replay_no_delivery_path` came 228 to 859 s after the fleet
  re-registered (859 s came from a run capped at 900 s, so it is a lower bound; nothing
  rose after 538 s in the three runs watched for 1800 s), and a 5-run pass at a settle
  time of 1200 s and a window of 600 s passed 5 of 5 (`converge` and `settletime` in
  `scripts/ha/ha-gateway-two-replica-probe.sh`). Those figures are that script's lab
  default for 20 agents on one host. They are not a service level, not a convergence
  bound for a production fleet, and not yet ratified by the project lead; settle time
  plausibly grows with fleet size.
- The no-op skips the device-token revoke sweep, the root-group add, the agent-online
  publish and the client-leaf signer, because the identity did not change (#9199, #5685).
- The gateway keeps one circuit breaker per upstream endpoint (#5648; see "Per-endpoint circuit
  breakers"). With several upstream **endpoints**, failures on one server open only its own breaker
  and the gateway keeps using the others. A layer-4 VIP in front of several replicas is ONE endpoint
  with ONE breaker, so failures on any server behind it count against it and can open it for all;
  `/readyz` then reports not ready even while a healthy server is reachable, and a load balancer
  probing it can drain the gateway. A second server replica is still not supported.

The durable cross-replica session lookup (WS-5, #4246 item 3, ADR-2002 section 7f)
resolves a session for `BatchHeartbeat`, `ProxyInventory` and `NotifyStreamStatus`
against the durable directory on any replica. Run exactly one server replica.
Deferred: the surfaces that read only the local registry (`/api/agents`, the dashboard
device list, `yuzu_agents_connected`, the guardian heartbeat reconcile) on a
replica that has not been hydrated by the replay, and the remaining failover and
restart validation scenarios (WS-9). The unique index on the directory's `session_id`
column (#5683) has shipped (see "Forged or colliding session ids" below).

**Degraded directory reads.** The posture differs per RPC on purpose.
`BatchHeartbeat` is fail-soft: sessions the replica holds locally are still
acknowledged, ingested and lease-renewed, and a session whose read failed and
that the replica does not hold is neither acknowledged nor listed (so the
gateway does not re-register in a storm). `ProxyInventory` for a session id the
directory does not know keeps `received=false` (the agent retries); a local
hint helps only on a degraded read or for a session that lost a race.
`NotifyStreamStatus` CONNECTED, when the directory read fails, is always
rejected (`acknowledged=false`), whatever session this replica holds locally,
and counted under
`yuzu_server_gateway_route_desync_total{op="notify_stream_status",outcome="connected_unverified"}`.
A replica cannot tell from its own state whether another replica has since
registered the agent again, so it does not guess. A successful read counts a
delayed CONNECTED for a session this replica has since superseded as
`stale_connected_session`.
`yuzu_gw_upstream_notify_dropped_total` does not count a rejected CONNECTED.
A gateway that includes #5695 counts it in
`yuzu_gw_upstream_notify_unacknowledged_total{event="connected"}` and sends it
again after a backoff while it holds the session, so a `connected_unverified`
rejection is put right once the directory reads again (see "When the server
does not record a notification"). Until then the agent keeps heartbeating but
is not dispatchable from that replica, for the outage plus up to 60 s (the
gateway's resend backoff cap), or up to 10 minutes once the refusal has lasted
15 minutes (the gateway's slow phase, "When the server does not record a
notification"); both are derived from the documented backoff, not measured. An older gateway does not retry it: that
server counter is then the only signal, and the agent cannot receive commands
until it reconnects. When the read succeeds, the local fallback applies only if
the directory row is absent or tombstoned, or the session is one this replica
recorded as having lost a race; a row with a different session id rejects the
CONNECTED (`stale_connected_session`). A DISCONNECTED proceeds on the local
check. Every degraded read counts under
`yuzu_server_gateway_route_write_failed_total{op="session_lookup"}` (despite
the metric name, that op is a read).
`yuzu_server_gateway_route_degraded_renewal_total{op="batch_heartbeat"}` counts
batches, not sessions: it rises once per `BatchHeartbeat` whose read degraded
and that still renewed at least one locally held session.

**Read bound (capacity).** The 500 ms hot-path timeout bounds only the wait for
a database connection. A batch of n distinct session ids then runs
ceil(n/1024) statements on that one connection, each bounded by the server's
Postgres `statement_timeout` (30 s by default), with no overall deadline. The
server does not cap the number of ids in a batch; the gateway sends one batch
per buffer chunk (about 3 MiB) and buffers at most `max_heartbeat_buffer`
sessions (default 10,000), so a default gateway's batch needs at most 10
statements. A slow but reachable Postgres therefore lengthens a large batch
roughly in proportion to its size.

**Rolling upgrade.** An old replica answering a batch reports directory-known
sessions as unknown, so the gateway re-registers those agents. Drain the old
replica first and run one replica.

#### Forged or colliding session ids

The session id on the gateway-to-server hop is asserted by the gateway.

- The agent identity of a heartbeat, inventory report or stream notification is
  taken from the durable directory row for that session id, never from a field on
  the wire.
- A session id that matches more than one directory row is refused: it is
  neither acknowledged nor listed, and counts under
  `yuzu_server_gateway_route_desync_total{op="session_lookup",outcome="ambiguous_session"}`
  (alert `YuzuGatewaySessionAmbiguous`). It means duplicate placement, two
  concurrent adopts of one id (below), or a forged presented id. Since the
  unique index (#5683) a duplicate can exist only after that index was dropped
  by hand (see "Recovering a missing unique session index" below).
- An unreadable directory is never treated as "unknown" (which would trigger a
  re-register). A session this replica itself registered (a local hint) is
  still acknowledged, lease-renewed and ingested during the degrade, which
  suspends the ambiguity refusal for that window.
- The gateway reaches the server over mTLS with the gateway peer SPKI pin, and
  `ProxyRegister` rejects a presented session id that is not `gw-session-`
  followed by 32 lowercase hex characters
  (`yuzu_server_gateway_route_desync_total{op="proxy_register",outcome="malformed_session_id"}`).
- `ProxyRegister` refuses to adopt a presented session id that a different
  agent's committed directory row already holds, counted under
  `yuzu_server_gateway_route_desync_total{op="proxy_register",outcome="session_held_by_other_agent"}`
  (alert `YuzuGatewaySessionHeldByOtherAgent`; expected rate zero, so any
  increase means a forged or colliding id from a pinned gateway, except the
  bounded one-time migration artifact described under "One-time dedup at
  upgrade" below, which has its own carve-out and limits). A unique
  index on `session_id` (migration v5, #5683) serialises two concurrent adopts
  of one id for different agents: the second is refused with the same
  `FAILED_PRECONDITION` and the same counter, so no duplicate row is created
  (the ambiguity refusal above remains as defense in depth for a hand-dropped
  index only). A stream notification (CONNECTED) that presents an id another
  agent holds is refused the same way when the presenting agent has no directory
  row (the fallback insert is what the unique index refuses): the placement is
  not published, the notification is not acknowledged, it is counted under
  `yuzu_server_gateway_route_desync_total{op="announce_connected",outcome="session_held_by_other_agent"}`
  (same alert) and a `gateway.session_held_by_other_agent` audit row is written
  (without the session id). An agent that still has a row, including a
  tombstone, is not covered: its CONNECTED lands as `session_mismatch` and does
  not unpublish (the tombstoned-victim residual recorded in ADR-2002 7f "Still
  open", #6339, unchanged by this change). The index cannot see another
  agent's row that was already tombstoned
  (after a Postgres outage longer than 270 s): the presented id is then
  reclaimed and resolves to the presenting agent until the original agent's
  stream reconnects. If the original agent was already listed for replay, its
  replay is refused and forces that reconnect; otherwise the window lasts until
  the original agent next reconnects for any other reason.
- The gateway logs every `FAILED_PRECONDITION` replay answer (a malformed id,
  an id held by another agent, or a superseded session) as
  `Registration replay: <agent>'s presented session was superseded`; the
  server's WARN line and the `outcome` label on
  `yuzu_server_gateway_route_desync_total{op="proxy_register"}` tell the three
  refusals apart.

The evidence for these decisions is the metrics above and the server log (ids
are sanitized and truncated); there is no per-event audit row, except the
`announce_connected` refusal above (the `ProxyRegister` replay refusal writes
none). Paste a session id from a log line into SQL only if it matches
`^gw-session-[0-9a-f]{32}$`.

**One-time dedup at upgrade.** Migration v5 tombstones every row of a group of
rows that already shared a session id (expected: none) and logs
`migration v5 tombstoned N agent_routes row(s)` once; the count is exported as
`yuzu_server_gateway_route_session_dedup_total`. A non-zero value means those
agents re-registered through the normal heartbeat replay (one or two heartbeat
cycles; up to about 2 minutes if the circuit breaker of a gateway that includes
#5695 had opened, about 6 minutes on an older gateway); find
how the duplicate arose. The counter is present when the server runs with
`--gateway-upstream` and reads the migration of THIS start only: it reads 0 on
any later restart. The durable record is the `route_meta` row
(`SELECT value FROM gateway_route_store.route_meta WHERE key = 'v5_session_dedup_tombstoned_rows';`),
and a later start logs it once at INFO. A tombstoned agent's replay can lose the
race to another tombstoned agent that presented the same id first; the loser is
refused (`session_held_by_other_agent`) and re-registers with a fresh session.
So when `YuzuGatewaySessionHeldByOtherAgent` fires, the refusals can be the
one-time migration artifact ONLY IF BOTH hold: (a) the number of
`op="proxy_register"` `session_held_by_other_agent` refusals since that start,
summed over every server replica, is at most N, the number of rows migration v5
tombstoned on that start (`yuzu_server_gateway_route_session_dedup_total` on the
migrating start; the
`migration v5 tombstoned N` WARN, or the `route_meta` value after a restart),
because a tombstoned group of k rows can produce at most k-1 refusals (N is a
safe upper bound; the recovery block's own tombstones produce the same refusals
but `route_meta` does not count them, so record that `UPDATE`'s row count and
time and apply the same rule); count the refusal WARN lines rather than the
counter if any replica restarted since the migrating start (the counter resets
on restart); any `op="announce_connected"` refusal is NOT the
artifact; and (b) they all occur within that start's window: one or two agent
heartbeat cycles (30 s by default, `--heartbeat` changes it), plus the gateway
circuit breaker's backoff if it opened (up to 30 s on a gateway that includes
#5695, cap `circuit_breaker_max_reset_timeout_ms` in
`gateway/config/sys.config`; up to 300 s on an older gateway), plus the replay
(on a #5695 gateway a random start delay of up to 1 s,
`registration_replay_start_jitter_ms`, then up to 24 registrations in flight at
once, `upstream_replay_concurrency`; on an older gateway a drip of about 20 ms
per agent): allow roughly 2 minutes at the defaults when every gateway includes
#5695 (plus the replay itself: the gateway's agent count times the server's `ProxyRegister` time, divided by 24; about 10 s for 5,000 agents at 50 ms a call), or roughly 6 minutes
plus 20 ms per agent if any gateway is older.
Refusals that continue past that window, or exceed N, are NOT the artifact
(escalating errs on the safe side): treat them as a forged or colliding id.
Refusals inside the bound and the window are still NOT proof of benignness: a
forged presenter acting at
the same time could hide inside them, and a forger that wins the reclaim of a
tombstoned id makes the legitimate agents' refusals look identical. The rule
only lets you stop escalating once refusals have stopped inside the window:
re-check the refusal count after the window has passed, and do not silence the
alert beyond the window (it has no `for:` and uses `increase()[1h]`, so a
silence would hide later refusals). The counter keeps its migrating-start value
for the whole process lifetime, so it proves nothing about timing; establish
timing from the WARN timestamps (after any restart the counter reads 0 and the
`route_meta` value has no timestamp, so use the earlier start's WARN time or the
deploy time, with the `route_meta` count; while the store is still at version 5,
`SELECT version, to_timestamp(upgraded_at) FROM public.schema_meta WHERE store = 'gateway_route_store';`
gives the time v5 was applied, but a later store migration overwrites it, then
use the logs). If the migrating start's time or log
cannot be found, escalate.
See
[upgrading](upgrading.md#behaviour-change-gateway-sessions-are-unique-per-agent-a-one-time-migration-gateway_route_store-v5-5683).

**Recovering a missing unique session index.** The unique index is named
`ux_agent_routes_session_id` and the server recognises a lost race only by that
exact name. If an operator dropped it (the `YuzuGatewaySessionAmbiguous` alert is
the symptom), restore it in this order. Use the exact name: an index under any
other name is not recognised, so a racing adopt fails as a generic route-write
error, `ProxyRegister` answers `UNAVAILABLE` and the gateway counts that against
its circuit breaker.

0. Check first whether the correct index exists:
   `SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway_route_store' AND c.relname = 'ux_agent_routes_session_id' AND i.indrelid = 'gateway_route_store.agent_routes'::regclass AND i.indnatts = 1 AND i.indkey[0] = (SELECT attnum FROM pg_attribute WHERE attrelid = i.indrelid AND attname = 'session_id') AND i.indisunique AND i.indisvalid AND pg_get_expr(i.indpred, i.indrelid) = '(session_id IS NOT NULL)';`
   A row means the index is unique, valid, on `agent_routes(session_id)` and partial
   with exactly the predicate `session_id IS NOT NULL`: do not run
   the block below (the duplicate is already gone and the alert clears within
   the hour; running it anyway is harmless but rebuilds the index under the
   lock). No row means it is missing, invalid or of another shape: continue.
1. Find the duplicates (optional; the block below tombstones none if there are
   none):
   `SELECT session_id, array_agg(agent_id) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL GROUP BY session_id HAVING count(*) > 1;`
2. Tombstone the duplicates and recreate the index in ONE transaction. The lock
   stops any writer creating a new duplicate in between, and the tombstone is
   the statement migration v5 uses (every row of each duplicate group; the
   affected agents re-register through the replay). Run it as one block: save
   it to a file and run `psql -v ON_ERROR_STOP=1 -f block.sql`; do not paste it
   into a session with `ON_ERROR_ROLLBACK` enabled or a client that wraps
   statements in savepoints (a failed `LOCK` would then leave the `UPDATE`
   applied and the index unbuilt). Before running it, list who holds or waits
   for a lock on the table, and avoid `pg_dump` windows (an empty result means
   nothing is in the way):
   `SELECT l.pid, a.state, a.application_name, a.xact_start FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE l.relation = 'gateway_route_store.agent_routes'::regclass AND l.pid <> pg_backend_pid();`
   ```sql
   BEGIN;
   SET LOCAL lock_timeout = '5s';
   SET LOCAL statement_timeout = 0;
   LOCK TABLE gateway_route_store.agent_routes IN ACCESS EXCLUSIVE MODE;
   UPDATE gateway_route_store.agent_routes
   SET session_id = NULL, lease_until = NULL, cluster_id = NULL,
       gateway_node = NULL, stream_home_id = NULL, updated_at = now()
   WHERE session_id IN (
       SELECT session_id FROM gateway_route_store.agent_routes
       WHERE session_id IS NOT NULL GROUP BY session_id HAVING count(*) > 1);
   -- only reached when the Check-first query returned no row: this clears a
   -- stray/invalid/wrong-shape object of that name
   DROP INDEX IF EXISTS gateway_route_store.ux_agent_routes_session_id;
   CREATE UNIQUE INDEX ux_agent_routes_session_id
       ON gateway_route_store.agent_routes (session_id) WHERE session_id IS NOT NULL;
   COMMIT;
   ```
   You do not need to stop the server. While the block runs, the live server's
   statements on `agent_routes` stall: during the lock wait (a pending
   `ACCESS EXCLUSIVE` request queues new statements) and during the build (about
   2.4 s per million rows). A stalled statement waits at most the pool's 10 s
   `lock_timeout` (set on every pooled connection, `pg_pool.hpp`) and then fails
   as a degrade: fail-closed operations (`ProxyRegister`) return `UNAVAILABLE`
   and feed the gateway circuit breaker; fail-open writers only count under
   `yuzu_server_gateway_route_write_failed_total`. The build phase stalls
   statements that long only above about 4M rows, but a lock wait behind a long
   holder degrades queued statements at ANY table size. That is why the block
   waits only 5 s, below the pool's 10 s (the migration's own 30 s wait runs at
   start-up, before the gateway listener is up). If the lock is not granted
   within 5 s the block gives up and nothing changed, so it is safe to retry.
   Record the `UPDATE n` row count, the time and the operator in the change
   ticket: Yuzu does not audit this manual change (rely on database statement
   logging or pgaudit if enabled).
   To get a SQL session: on the single-node composes run
   `docker compose exec postgres psql -U yuzu -d yuzu` (or
   `psql "$YUZU_POSTGRES_DSN"`); in `docker-compose.ha-postgres.yml`
   `postgres` is only a network alias on HAProxy (port 5432 forwards to the
   current Patroni primary), so connect through that alias or exec into the
   current Patroni leader (a replica rejects the block with a read-only
   transaction error, which is safe).
3. Drop the old non-unique index only if it still exists (a no-op when
   migration v5 already ran):
   `DROP INDEX IF EXISTS gateway_route_store.agent_routes_session_id_idx;`

If the server will not start after an upgrade because an object named
`ux_agent_routes_session_id` already exists with another shape, migration v5
failed on purpose and rolled back. The server log shows
`PgMigrationRunner: migration v5 failed for gateway_route_store:` carrying the
Postgres error `relation "ux_agent_routes_session_id" already exists`, followed
by `GatewayRouteStore: schema migration failed`. Drop that object
(`DROP INDEX gateway_route_store.ux_agent_routes_session_id;`, the same clean-up
the `DROP INDEX IF EXISTS` line in the block above performs) and restart: the
migration then removes any duplicates and builds the correct index itself, so
do not also run the recovery block.

**Agent dependency.** The ordinary restart path above does not need the agent
to do anything. When the gateway does disconnect an agent process (an
`accepted=false` replay answer, or a session the server reports as superseded),
the agent has to register again by itself. In the
[connection-binding test record](../security-reviews/gateway-heartbeat-connection-binding-2026-10-03.md),
released agents v0.13.0 and v0.14.0-rc6 with default settings did not
re-register after a `NOT_FOUND` heartbeat rejection, while the same agents run
with `--no-auto-update` did; the cause is inferred to be bug #2182, fixed by
#5183, which ships in 0.15.0. Agent v0.12.0 never recovered by itself in
that test. Restarting the agent is the interim action for an agent that stays
disconnected. Running an agent with `--no-auto-update` avoids the wedge but also
disables the OTA update channel for that agent.

**Without the reconcile** (a gateway that does not yet read the verdict, or a
verdict that never reaches the replay) the symptom was the following. Observed
on one local development rig with one agent, plaintext, one core replica, after
a server-only restart (about 12.5 s and 300 s of downtime): `/health`
`agents.online` stayed 0 for about 280 s and about 270 s, and the gateway
never replayed (no log line, `yuzu_gw_registration_replay_total` 0). The
server logged `BatchHeartbeat: unknown session` (at debug level) and the WARN
`GatewayRouteStore renew_leases guard rejected the write (outcome=unknown_session ...)`
every 30 s, and `ProxyInventory: unknown session` when an inventory report
arrived. A command to the agent was delivered only while its route lease was
unexpired and was refused with `503 no agent connected` afterwards. After a
300 s outage there was no delivery window at all. TLS, several agents, several
replicas and graceful shutdown were not tested.

**Rollback.** A plain revert of the gateway. There is no schema, no migration
and no new required configuration; the two tunables are optional application
env keys with defaults, which a reverted build ignores.

#### Known limits

- **Heartbeat buffer: agent snapshot size, server limit, shutdown flush.**
  (1) The agent's snapshot size is not bounded by this change. The agent proto
  comment says a snapshot is typically 5 to 20 KB, while 200 to 800 KB was
  observed on one busy rig host with the Echo plugin, and the server accepts a
  snapshot of up to 2 MiB (`kPushedSnapshotMaxBytes` in `fleet_topology_store.hpp`,
  read from the code). The gateway keeps each request under the server's limit by
  chunking and by eviction, but a smaller snapshot from the agent side is the
  real fix; it is tracked as a follow-up for the agent side (no issue number
  yet). (2) The server's gRPC receive limit of 4194304 bytes is the library
  default and is not configured explicitly by the server (INFERRED from reading
  the server code; not run), so the gateway's chunk size of about 3 MiB depends on
  that default staying as it is. It is not raised by this change. (3) The
  gateway's shutdown flush waits at most 5 s and sends at most 8 chunks; it is
  best effort. A shutdown with a backlog that needs more chunks, or that does not
  finish inside that time, loses what is still buffered with the process (INFERRED
  from the code; not run). Losing buffered heartbeats at shutdown costs only older
  heartbeat state. (4) One heartbeat larger than the chunk limit (after its snapshot
  is removed), or with more than 512 status tags, or with a status tag key or value
  over about 64 KiB or more than about 256 KiB of tag bytes in total (checked before
  the UTF-8 repair, which is then not run), loses all of its status tags and
  is counted as `heartbeat_oversize`; the heartbeat itself is kept, so an agent that
  keeps sending such heartbeats still renews its lease but has no status tags until
  it is fixed. (5) An exit that escapes the flush RPC no longer ends the
  buffer process (it used to be able to, losing every buffered heartbeat), and
  the buffer's crash-report status shows counts only, not heartbeat contents.
- **Registration runs in parallel, bounded by permits** (#5695; it was serialised
  through one process). See "Upstream call permits". A request that waits for a permit
  and runs out of time is refused and never sent; a call already in flight to the server
  is not cancelled when the agent gives up, but the server is told the deadline
  (`grpc-timeout`) and may stop it. The `upstream_pool_size` key in the shipped
  `sys.config` files does nothing (nothing reads it); the connections per endpoint are the
  channel's `pool_size` option (default 1, see [The upstream client](#the-upstream-client)),
  and a larger pool raises the stream ceiling the permits must stay under.
- **Queued upstream calls are not bounded per connection (accepted residual risk, part of
  the unauthenticated-port family).** The agent listener is unauthenticated by design, and
  a request is decoded in full before any handler sees it. A client that repeatedly sends
  a large `Register` and resets the stream can keep decoded requests waiting for a
  permit (each in its own request process, freed when the stream is reset); they are
  bounded by the register wait queue (10000), Cowboy's cancel-stream rate limit
  (`max_cancel_stream_rate`, an `http2` option) and memory, not by a per-connection
  quota. The same family covers the decode amplification of a message that fits
  `max_message_bytes` and the half-open connection flood described under "Connection ceilings and the
  unauthenticated ports". The decode-side bound is the first follow-up; until it lands,
  limit connections and request rate per source at the L4 balancer or firewall.
- **R2b: a route row tombstoned while the server stayed up is not repaired by this
  reconcile.** OBSERVED: during a 6.9 minute network partition between the
  gateway and the server, with the server staying up (the traffic went through a
  TCP proxy), the server's lease reaper tombstoned the agent's route row.
  `/health` stayed at `agents.online` 1 and commands kept working, because the
  server's in-memory session was intact. After the partition healed there was
  no verdict, no replay and no `ProxyRegister`, the `renew_leases` shortfall
  warning repeated every 30 s, and the route row was still tombstoned 4 minutes
  later (commands still returned a result within 1 s). INFERRED from
  `gateway_service_impl.cpp`: the verdict is computed from the server's
  in-memory session map only, so a tombstoned row with a live in-memory session
  never produces one. INFERRED impact: harmless with one replica, because
  dispatch uses the in-memory map and does not consult the durable directory; a
  gap for HA and multi-replica routing. This is not fixed by this change. The state was
  reproduced twice in a later rig run (partitions of 431 s and 411 s; E4), with the same
  outcome for 120 s after the partition healed. The observed run had no breaker
  transition and no replay (no replay and no `ProxyRegister` followed the
  partition), so an earlier breaker-recovery full replay could not have repaired
  that run, and R2b itself is not caused by this change. The next entry narrows
  an incidental repair path that exists only when a breaker transition happens to
  coincide with a tombstoned row. It is
  related to #4627 (the reap-versus-replay race after a drain that runs past the
  270 s reap eligibility horizon, 90 s lease plus 180 s grace). Signal: a repeating `renew_leases` shortfall
  warning on the server with no `Registration replay` line on the gateway after
  a partition heals. Recovery action, OBSERVED in the later rig run (E4, 1 agent,
  agent build containing #5183, plaintext): restarting only the agent re-armed
  the route row at +10.5 s with a new session id, with `agents.online` 1
  throughout; restarting only the gateway re-armed it at +14.2 s, the agent
  re-registering by itself, also with a new session id. Commands kept working
  throughout and returned in 1 s afterwards. Both actions give the agent a new
  session (the old one is not preserved), and a gateway restart disconnects every
  agent that node holds (see "Upgrade day" above). Not tested: other partition
  lengths, several agents, and released agent builds without #5183, which did not
  re-register by themselves after a rejection in the earlier tests (see "Agent dependency"). Without
  an action the row stayed tombstoned for the 4 minutes observed in R2b and the
  120 s observed in E4.
- **A tombstoned route row is not repaired by a breaker recovery.** The server
  lists only the sessions missing from its in-memory map, so a session it still
  knows whose durable route row was tombstoned (the entry above) is never named by
  a verdict. A breaker-recovery full replay used to be an incidental repair path
  for such a row, when a breaker transition happened to coincide with it; it was
  not observed to repair R2b (that run had no breaker transition), and R2b itself
  is not caused by this change. Since #5695 a breaker recovery replays nothing, so
  the row waits for the agent's own reconnect. Not observed on a rig. Tracked as a
  follow-up (no issue yet), together with the entry above.
- **A crash report can still contain the enrollment token, certificate or CSR of
  a registration in four cases: use of the modules outside the application, a
  report shape the redaction filter does not recognise, new code hot-loaded into a
  running node, and any other process that holds a registration request and is not
  named here.** Three gateway processes hold or are sent a registration request:
  the upstream client `yuzu_gw_upstream` (every agent waiting in the replay queue,
  and a request in flight), the per-agent process `yuzu_gw_agent` (the stored
  request of its own agent) and the routing registry `yuzu_gw_registry` (it
  receives the request in the message of its `register` call and keeps it in an
  ETS table). Three layers now cover those three processes. First, `format_status`
  exists for all three and redacts the stored request: for the upstream client the
  replay queue and the recent-replay stamps (shown as sizes), the held
  stream-status store and the probe record (shown only as `notify_pending_len`, a
  count, and `notify_probe_held`, true or false, so `sys:get_status(yuzu_gw_upstream)`
  shows no session id or peer address), the last message (the
  `notify_stream_status` cast is redacted too: the agent id and the event are
  kept, the session id, peer address and stream home are replaced), the
  reason and the debug log (INFERRED from `format_status` and unit tests, not run on a rig); for the per-agent process the stored registration
  request; for the registry the request inside the `register` message. Second, a
  request can no longer leave through an exit reason: an exception raised inside
  the upstream client's own RPC calls is caught and counted as an RPC error (code
  `exception`; a local request encoding failure is not a breaker failure, see Known
  limits), and the three caller side call sites that carry a registration
  request go through one wrapper, `yuzu_gw_safe_call`, which catches an exit of the
  call (the called process crashing, the call timeout, or the process not running
  during a restart). The sites are `yuzu_gw_upstream:proxy_register/1`,
  `yuzu_gw_upstream:proxy_inventory/1` and `yuzu_gw_registry:register_agent/7`. The
  callers get `{error, upstream_unavailable}` from the first two and
  `{error, registry_unavailable}` from the third. The exit reason carries the
  request and is never logged or returned. The wrapper logs at most one warning per
  second for each called process on a node, and the warning names only the class of
  the exit (`noproc`, `timeout` or `other`). The Register handler answers a gRPC
  `UNAVAILABLE` status for `upstream_unavailable`, as for `circuit_open` and the
  other refusals the gateway makes itself (#5695; it answered `INTERNAL` before),
  and `INTERNAL` for any other `{error, _}`, and the agent retries registration on any non-OK
  status (read in `yuzu_gw_agent_service.erl` and `agents/core/src/agent.cpp`; not
  run). The third site matters because a failed registry call in the per-agent
  process's init used to exit that init with a reason that embedded the
  `RegisterRequest`, which the Subscribe handler then logged (INFERRED from the
  code; not run). The agent process now answers a failed registry call with the
  fixed reason `registry_unavailable` to the Subscribe handler that waits for it,
  and stops with reason `normal`, which writes no crash report (since PR #5695 the
  registration runs after the agent's `init/1` has returned, so the agent
  supervisor never waits for the registry). Before this, the gRPC server library logged the exit of
  the calling handler process at INFO together with the whole request (OBSERVED by a
  security reviewer running the real application with a real gRPC client, for three
  triggers on the upstream client: a crash with a call queued, a 30 s stall with no
  crash, and the restart gap). A later security review, running the real application,
  found two more call sites that put the request into a crash report (OBSERVED):
  a Register while the registry process was down (the ETS insert error carried the
  request in its stacktrace) and a Subscribe while the agent supervisor was down
  (the `start_child` exit carried the request in its arguments). The exit wrap now
  covers both, and each returns a fixed error that carries no request. Third, a logger primary filter,
  `yuzu_gw_crash_redact`, installed when the application starts, now covers five
  processes: `yuzu_gw_upstream`, `yuzu_gw_agent`, `yuzu_gw_registry`,
  `yuzu_gw_router` and `yuzu_gw_heartbeat_buffer`. The router and the heartbeat
  buffer hold command requests and heartbeat status tags, not registration
  requests; they were added after a security review found that a crash of the
  router printed the command request with its parameters (OBSERVED, see "Subscribe
  Stream Proxy") and reported that a crash of the buffer would print fleet tags
  (not reproduced here). The router now also has a counts-only crash status, like
  the buffer's. A process
  is covered when it is registered under one of those module names or was started
  by that module's `init/1` (a crash report still names it after its name is gone,
  and the per-agent processes never had one). The filter rewrites four report
  shapes. In the `proc_lib` crash report of a covered process the mailbox becomes
  a count, the process dictionary becomes a count, and the exception keeps its class
  with the reason and stacktrace reduced so that no argument list remains (only the
  first process of a crash report is rewritten, not the neighbours listed after
  it). In the `gen_server` terminate report of the upstream client or the registry,
  and the `gen_statem` terminate report of a per-agent process (matched by the
  callback module in its `modules` list), the reason is reduced the same way; the
  terminate report of `yuzu_gw_agent` also redacts its queue and last event, where
  present. In a
  supervisor report whose offender is a covered process, the reason is reduced
  likewise (the offender is matched by its child id for the upstream client and the
  registry, and by the module in its start spec for the per-agent processes,
  because their child id is the shared word `agent`). Reports of every other
  process pass through unchanged. A crash of a per-agent process printed its stored
  request before this change (OBSERVED by the same reviewer with a forced crash). A
  crash from any other source (for example a function clause in a helper that was
  handed a request) would otherwise print that function's argument list, because
  OTP appends the stacktrace after `format_status` runs; with the application
  running, the filter removes the argument lists from that report as well. If the
  filter itself raises, the event is kept with a fixed message that names no data.
  The filter reduces reasons and stacktraces with the functions the upstream
  client's `format_status` uses (`redact_why` and `redact_stack`), so those two
  share one implementation. They are verified by unit tests on the real processes
  (the final test count is on the PR). A later rig run (E5, release build, plaintext, 30 agents) crashed the upstream client with a call queued, crashed three per-agent processes and suspended the upstream client for 35 s, and found none of the seven markers (the real enrollment token, the two certificate markers, the three field names and a synthetic canary) in the gateway log in any variant; with the filter removed the upstream crash printed all of them. That rig's certificate and CSR fields were empty, so synthetic values stood in, and a crash of the registry process was not run. The residual
  is therefore: (i) use of the modules outside the application (the filter is
  installed at application start, so a bare `yuzu_gw_upstream`, `yuzu_gw_agent`,
  `yuzu_gw_registry`, `yuzu_gw_router` or `yuzu_gw_heartbeat_buffer` started in a
  shell has no filter); (ii) a report shape the
  filter does not recognise (an OTP release that formats the report differently);
  (iii) hot-loading the code into a running node, because the filter is
  installed at application start and a hot-loaded node would not have it (hot code
  upgrade is not a supported deployment path for the gateway: the appup in the
  repository is an old skeleton from 0.1.0 to 0.2.0, no relup is built, and the
  runbook above says to restart; INFERRED from a search of the gateway sources,
  the CI workflows and the docs); and (iv) any other process that holds a
  registration request and is not named here. Only the five processes above were
  checked, and a crash of the registry, the router or the buffer was not run on a
  rig. The gRPC handler processes for
  Register and Subscribe hold the request while they run; their two call sites
  named above (a Register while the registry is down, a Subscribe while the agent
  supervisor is down, and the command request that the management handler hands
  to the router) are now covered, and other handler-process call sites were
  searched by grep, not exhaustively audited, so what a crash report of one of
  them would print is not established (INFERRED, not measured). Operator guidance:
  treat any gateway crash report as sensitive.
  As defence in depth, if your log pipeline is shared, you can also bound how much
  of a term the logger prints with the `chars_limit` and `depth` options of the
  `logger_formatter` (set in the handler's `formatter` config; a size bound, not a
  redaction, and not tested here); it is not the main remedy. The shipped
  `gateway/config/sys.config` and `sys.config.prod` set neither: their default
  handler sets only a level and a formatter template (read at this commit).
- The several-replica and agent-dependency limits are described above.
- **Per-connection session cap residuals.** A handler that dies between storing
  its pending row and committing it leaves one row with no index entry, which the
  pending time to live sweep removes (a row stored and not yet committed when its
  connection went down is likewise outside the removal after the grace, which
  follows the connection's index: its own commit or the sweep removes it); a reserve call that times out at 5 s can
  leave a reservation until the time to live; a `Subscribe` can be refused because
  of the brief gap between its taking the pending row and its entry among the
  sessions being started (the agent retries, INFERRED about 2 s later); and a count
  can be one too high for a moment, so a refusal can come one slot early. Details
  under "Per-connection session cap" in Configuration.
- **Cold-start notifications were shed at the in-flight limit, so most route rows
  had a session but no placement (never announced) until the replay ran. Fixed by
  #4632 (hold instead of drop).** Before the fix, OBSERVED in rig pass 6 (runs K1 and K6 of that pass)
  and in the cold start of pass 5 run J1 (recorded in the
  [verdict replay evidence record](../security-reviews/gateway-heartbeat-verdict-replay-2026-10-04.md)),
  and it was measured again on the previous build for #4632 (see the
  [evidence record](../security-reviews/gateway-notify-pending-store-2026-10-05.md)): after a cold
  `Subscribe` wave of 1000 simulated agents
  `yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}` was 987 (989 and
  988 in two repeats, and 1953 after 2000 agents), the server's route table
  before the restart showed `live=13 tomb=987` (the `tomb` label was wrong: a
  later measurement of the previous build found 0 tombstones and 989 rows with a
  session and no placement, never announced), and with 30 real agents cold
  started the same effect gave 13 drops (not reproduced in the later control runs,
  which dropped nothing at 30 real agents, where each notification took 1 to 2 ms
  and the in-flight count never reached 10; a control run that started 30
  simulated agents at the same instant did drop 20, so the earlier drops came
  from simultaneous starts, INFERRED). `MAX_NOTIFY_INFLIGHT` is 10 in
  `yuzu_gw_upstream.erl` and a `CONNECTED` beyond 10 in flight was shed. Now a
  notification beyond 10 in flight is held and sent first in first out (see
  "Stream Status Notification"). Measured after the fix (OBSERVED on a loopback rig with a debug-built server,
  PostgreSQL with fsync off, on a shared host): the previous build dropped 989
  notifications in each of two 1000-agent waves (11 routable rows, 989 rows with a
  session id but no placement, unchanged over 76 s) and 1935 in a 2000-agent wave
  (65 routable rows). The fixed build dropped 0 in five 1000-agent waves (1000
  routable rows, all registered in about 1.9 s, 100 ms samples of held keys peaked
  at 660 to 762 (the one run traced event by event had a maximum of 989) and the
  gauge was back to 0 within about 0.3 s, in-flight workers peaked at 10) and 0 in
  two 2000-agent waves (2000 routable rows, 100 ms sample peaks of 1850 and 1906;
  the event-level maximum was not measured at 2000). With 30 real
  agents neither build dropped anything (in-flight workers peaked at 4 and 2, below
  the limit of 10), so that scale does not separate them. A 5 minute steady state
  with 30 real agents logged no warnings or errors and both gauges stayed at 0.
  The statements below are INFERRED from the code. Residuals:
  - The cap. A notification for a new key is still lost, and counted, when the
    store is at its cap: a new key is admitted only while the held keys plus the
    key of a half open probe in flight stay below `notify_pending_max`.
  - A worker that dies after taking a notification (killed or crashed, so it
    returns no result) loses it, counted in
    `yuzu_gw_upstream_notify_lost_total{reason="crashed"}`. Since #5695 a worker
    that returns an RPC error no longer loses it: the notification is held again
    at the head of the store and retried, and while the breaker is closed the
    failure counts against it (see "Failed sends are retried" above; INFERRED
    from the code and unit tests). On the #4632 build the runs below used, a
    returned error lost the notification, uncounted, and ordinary notification
    results did not drive the breaker. Measured on that build (OBSERVED): with the server stopped by SIGSTOP and resumed 12 s later,
    10 of 10 notification workers timed out (the 5 s call timeout; the 6.05 s in
    the rig notes is measured from the SIGSTOP, and the requests were dispatched
    about 1 s later) and logged `Failed to
    notify stream status`, yet all 10 events still took effect at the server,
    because the requests were already in the frozen server's socket buffer. When
    the frozen server was killed and restarted instead, 0 of 10 stop notifications
    reached it: 51 s later the route directory showed 30 routable rows for 20 live
    agents, and at 141 s 20 routable rows and 10 placed rows without a lease. On a
    gateway that includes #5695 those timed-out notifications are held and sent
    again, so in the first case the server can receive the same notification
    twice and in the second the stop notifications are sent again once the server
    answers (INFERRED from the code, not re-run on a rig).
  - Shutdown loses the volatile store. Held entries are not flushed when the
    upstream client process or the gateway stops.
  - Workers orphaned by an upstream client restart are not counted by
    `yuzu_gw_upstream_notify_inflight` or the pending gauge, which describe the
    current process only.
  - The cap bounds retained keys, not memory or mailbox size. `ProxyRegister`,
    `ProxyInventory` and the replay still run synchronous RPCs inside the
    upstream client process, so casts accumulate in its mailbox while one runs,
    and a long mailbox makes the heartbeat buffer skip verdict casts (counted as
    `yuzu_gw_heartbeat_verdict_dropped_total{reason="queue_full"}`). OBSERVED during cold waves (a slow-RPC burst was not
    measured): the upstream process mailbox peaked at about the number of agents
    on both builds (999 to 1001 on the fixed build and 1001 to 1003 on the previous
    build, at 1000 agents); at 2000 agents the upstream process memory peaked at
    64.6 and 95.5 MB on the fixed build and 94.2 MB on the previous build.
  - With several core replicas, a late `CONNECTED` for an old session can still
    be accepted into the in-memory registry of a replica that holds that old
    session, while another replica registered a newer one (see the runbook row
    for an agent that is acknowledged but not dispatchable). The gateway cannot
    close that case.
- **A local encode failure never moves the circuit breaker, and a probe
  notification that cannot be encoded is evicted, not retried (standing
  invariant).** INFERRED from the code and unit tests, not run on a rig. The head
  held notification is the breaker probe. A request that fails inside the
  gateway's own request encoder (a text field that is not valid UTF-8, or an
  encoded size over 4194304 bytes, the server's receive limit) never left the
  gateway, so it says nothing about the server: that outcome is recorded as a
  local error, counted once in
  `yuzu_gw_upstream_rpc_errors_total{code="encode"}` (the value `exception` is
  kept for an exception out of the client or transport, which does count against
  the breaker) and logged as `Upstream RPC <Method> raised <Class>:<Why>` (for the
  size limit `error:request_too_large`), and it feeds the breaker neither as a
  success nor as a failure. When the probe's result is a local error, the
  entry is evicted (not requeued, not counted as coalesced), the breaker is left
  exactly as it was (no backoff doubling), one WARN names the agent and the short
  reason (`Evicted held stream status notification for <agent>: it cannot be
  encoded (<Class>:<Why>); the circuit breaker is not affected`; no payload is in
  the line), and the next held notification is probed at once. A store that holds
  only such entries drains to empty with the breaker still half open, and the next
  encodable notification closes it. Eviction happens only to the half open probe:
  with the breaker closed there is no probe, and an ordinary worker that meets
  the same encoder failure loses that one notification, logs `Failed to notify
  stream status` and does not touch the breaker (not retried; counted in
  `yuzu_gw_upstream_notify_lost_total{reason="rejected"}`, not in
  `notify_dropped`). An evicted `CONNECTED` leaves the agent acknowledged by the
  server but undispatchable until it reconnects; an evicted `DISCONNECTED` leaves
  it looking online in the server's registry until its route lease expires. A
  registration replay whose stored request cannot be encoded is skipped with a
  WARN and the drip continues. Everything else is unchanged and still counts as a
  breaker failure: a transport error, a timeout, a TLS error, an HTTP-level error,
  a server status that is not in the request-fault set described in the next item,
  any other exception out of the call, and a killed probe worker (which also
  requeues its entry at the head). A `Register` whose request carries text that
  is not valid UTF-8 is answered `INTERNAL` and logged as `Upstream Register
  failed`, and it does not count against the breaker, however many arrive. A
  request over 4194304 bytes is refused the same way (`error:request_too_large`):
  the server's stock receive limit would otherwise answer `RESOURCE_EXHAUSTED`,
  which is deliberately NOT a request fault because a server short of memory or
  threads answers it too. A daily-sync inventory batch can legitimately exceed
  4 MiB (the per-source caps sum to about 5.6 MiB; real captures are about
  50 KB), and through the gateway the agent then sees `INTERNAL` instead of
  `RESOURCE_EXHAUSTED` (8) and retries at its 30 s floor (INFERRED). The peer
  address (the agent's `:authority` header) is still sanitised where it is read
  and where the notification is admitted, so the notification is sent and the
  agent stays dispatchable instead of being evicted: a value that is not valid
  UTF-8 becomes `invalid`, and a longer one is cut to 255 bytes at a character
  boundary, with one rate-limited WARN per `Register` (`Register from agent
  <agent>: the peer address was replaced or cut to fit (original size <N>
  bytes)`; the size only, never the bytes). Where each value stamped on a
  notification comes from: `agent_id` is bounded at the gateway edge (1 to 256
  bytes, see the next item), `session_id` is minted by the server,
  `stream_home_id` is minted by the gateway, the peer address is sanitised, and
  `cluster_id` is converted at boot, with a refusal to start when it cannot be
  represented (see the `cluster_id` paragraph under "Configuration"; the
  fallback sentence under "Upstream client tuning" does not apply to it). A request
  that the gateway rejects locally (the edge bound, the local encode refusal)
  is neutral for the breaker, so it cannot trip it; load-driven store faults on
  the server still count. A new
  payload field that an agent controls must still be made safe or bounded where
  it is admitted, and a new field needs a deliberate decision (the key set of
  the notification is asserted in a test so that it cannot be added silently). A
  repeating eviction points at the gateway or its encoder, not at that agent.
  The agent id is in the eviction line only; the `raised` and `Register refused`
  lines carry none (see the "Reading an eviction or a `raised` line" runbook row).
- **A server status that means the request was wrong never moves the breaker,
  and the agent id is bounded at the edge (standing invariant).** INFERRED from
  the code and unit tests, not run on a rig. `Register` checks the agent id
  first, before the peer address is handled, a session is reserved or anything
  is sent upstream: an id that is empty, missing, not a binary or longer than 256
  bytes (bytes, not characters; exactly 256 is accepted) is refused locally with
  `INVALID_ARGUMENT` and the message `agent_id length exceeds 256 bytes or is
  empty` (the id is not in it), with one rate-limited WARN `Register refused: the
  agent id is empty or longer than 256 bytes (size <N> bytes)` (the size only;
  0 for a value that is not a binary). That is the server's own bound
  (`server/core/src/gateway_service_impl.cpp`, `kMaxAgentIdLength` in
  `auth.hpp`), so an agent sees the same status class as before, only earlier and
  without an upstream call. Before this change the gateway counted a request the
  server refused as wrong as an upstream failure, which could open the breaker;
  the problem pre-dates this change. As defence in depth the server
  statuses `INVALID_ARGUMENT` (3), `NOT_FOUND` (5), `ALREADY_EXISTS` (6),
  `FAILED_PRECONDITION` (9) and `OUT_OF_RANGE` (11) are a request-fault set that
  leaves the breaker unchanged on the call path and on the replay path: not a
  failure, and not a success either (the failure count is not reset and no
  registration replay starts), the same treatment as a local error. The server
  returns only 3 and 9 on these RPCs today (read from the server code); 5, 6 and
  11 are the same gRPC class and each has a test. This deliberately does not
  copy the replay path's own handling of status 9 (`do_replay_one` still counts
  it as a success, because there the answer is authoritative about the session).
  A half open probe notification answered with a request-fault status is retired
  (not requeued, because requeueing could loop for ever when the answer does not
  move the breaker), the breaker is untouched, and the next held notification is
  probed at once; the server cannot return such a status for
  `NotifyStreamStatus` today, so this is defence in depth. A half open breaker
  that receives only request-fault answers or local failures stays half open
  until a real RPC or probe decides. Every other status still counts as a failure
  (1, 2, 4, 7, 8, 10, 12, 13, 14, 15, 16), as does every transport error, HTTP
  level error and exception out of the client. Not mirrored at the edge: an agent
  id of 1 to 256 bytes that holds a control character, a comma, or (for an id the server
  has not seen before) any character outside letters, digits, `.`, `_`, `:` and `-`, is refused by the
  server (`INVALID_ARGUMENT`, before enrolment; the agent sees it wrapped in `INTERNAL`) and reaches it, one upstream
  call per request; the classification means it cannot open the breaker, and its
  gateway log lines are rate limited. The two signals for an edge refusal are the
  counter `yuzu_gw_register_refused_total{reason="agent_id_length"}` (every
  refusal) and the ` (N similar line(s) suppressed since the last)` suffix on the
  `Register refused` line.
- **A systematic local encoder failure is invisible to the breaker and to
  `/readyz`.** INFERRED from the code and unit tests, not run on a rig. Because a
  local encode failure never moves the breaker, a gateway whose own encoder fails
  for every request (a broken build, say) keeps the breaker CLOSED and `/readyz`
  ready. Its signature is that every `Register` is answered `INTERNAL`
  (`Upstream registration failed: {internal,<<"rpc exception <Class>:<Why>">>}`),
  `Upstream RPC <Method> raised <Class>:<Why>` lines appear (one per second at
  most, with a suppressed count, see the next item) and
  `yuzu_gw_upstream_rpc_errors_total{code="encode"}` rises. The shipped
  `YuzuGatewayUpstreamErrors` alert (rate above 0.1 errors per second, no `code`
  filter) covers it only above that rate, so `YuzuGatewayUpstreamEncodeErrors`
  (about ten increases of `code="encode"` in 10 minutes, `increase()` being
  extrapolated, so one rejected request stays quiet) is the alert for this case. It is per `rpc_name` with no sum and needs about one encode a minute, which a Register fault reaches on a gateway fronting about five or more agents; a small gateway, or an encode fault only on `inventory`, `notify_stream` or `guardian`, can stay under it, and for those the `Upstream RPC ... raised` log line and `yuzu_gw_agents_current` are the signals. The `encode` series is pre-seeded to 0
  for `register`, `inventory`, `notify_stream` and `guardian`, and `exception` for
  those four plus `batch_heartbeat`; a marshal failure on the heartbeat buffer's
  flush is counted as `code="exception"` and is not covered by the encode alert.
  See the runbook row for that signature.
- **Warnings that a refused registration can trigger are rate
  limited.** INFERRED from the code and unit tests, not run on a rig. One
  limiter, `yuzu_gw_safe_call:warn_limited`, allows one line per second per kind,
  and the next line logged after the interval ends with ` (N similar line(s)
  suppressed since the last)`; the first line of a kind is never suppressed.
  Kinds (all warning level): `Register refused: ...` (the agent id bound), `Register
  from agent <agent>: the peer address was replaced or cut to fit ...`,
  `Upstream Register failed: <reason>` (also `answer is not a response
  message`), `Upstream ReportInventory failed: <reason>`, `Upstream RPC <Method>
  raised <Class>:<Why>` (local and remote exceptions) and `Upstream RPC <Method>
  failed: <Status> <message>` for the five request-fault statuses only (the same
  line for any other status is not limited). Consequence for an outage: during a
  genuine upstream outage the per-Register line `Upstream Register failed:
  circuit_open` is now one line per second with a suppressed count, where the
  earlier gateway logged one line per refused `Register`. The per-event signal in
  an outage is the lines that are not limited (the `Circuit breaker:` transitions)
  and the ` (N similar line(s) suppressed since the last)` suffix; a `circuit_open`
  rejection never reaches the call, so `yuzu_gw_upstream_rpc_errors_total` does not
  count it. Not limited and unchanged: breaker
  transition lines, replay lines (including the superseded-session line),
  `Failed to notify stream status`, the eviction warning, the killed-probe
  warning and the probe-deadline warning.
- **A successful probe does not prove registration works.** INFERRED from the
  code, not run. The probe is a `NotifyStreamStatus` call, an in-memory session
  lookup on the server. A server whose `Register` path is failing (for example a
  degraded database) can still answer it, so the breaker closes, the next verdict
  starts the replay, the call-path failures of the replay reopen the breaker after
  the threshold, and the cycle repeats at the base interval (10 s by default) with
  no exponential growth, because a success resets the backoff; a full replay runs
  at most once a minute in that cycle. Judge such a server by
  the `Upstream Register failed` and `Registration replay` lines, not by the
  breaker state alone.
- **The server's upstream port does not pin the gateway's identity, and TLS 1.3
  is not offered on the agent edge.** OBSERVED on a loopback rig with `openssl`
  and gRPC client probes (not a packet capture): at the TLS layer the server's
  upstream port admitted a client certificate that chains to the run's CA,
  including the server's own certificate, so a certificate is checked for its
  chain and not for being the gateway's (the management listener is the one that
  pins a key; the gRPC layer of the upstream port was not probed). The agent edge
  speaks one way TLS 1.2 only: a TLS 1.3 client was refused with a
  protocol-version alert. This manual does not claim that the gateway identity is
  pinned on the upstream port or that the agent edge negotiates TLS 1.3; neither
  is true of the shipped build.
- **A refused `Subscribe` ends with its own status.** The handler returns or throws
  `{grpc_error, {Status, Message}}` and the gRPC layer sends that status as the stream's
  trailers: `INVALID_ARGUMENT` (3) when `x-yuzu-session-id` is missing, `NOT_FOUND` (5)
  for a session with no pending registration, `UNAVAILABLE` (14) when the
  per-connection session cap refuses it. Any other return, throw or crash of a
  handler is `INTERNAL` (13) with one log line naming only the method, the exception
  class and the top frame; the request, the context and the exit term are never
  logged. (Rig pass 6 observed the previous transport ending such a stream with
  status 2 and an error report; that no longer applies.) From `agents/core/src/agent.cpp` (read, not run) the
  agent re-registers on any non-OK status either way.
- Related tracked items: #5244 (an idempotent adopt: the #5649 change makes a replay of a session the
  server already holds as live no longer wipes placement), #4632 (stream-status notifications held
  instead of dropped, the change described under "Stream Status Notification";
  its residuals are listed under the cold-start item above), #5278 (verdict
  follow-ups: the desync log seam and a concurrent-handler test) and #5313
  (re-registration load measurement).
- Planned follow-ups, tracked as follow-ups (no issue numbers yet), in this
  order: (i) a server-side re-arm of a tombstoned route row when a lease renewal
  comes up short, with a new advisory list that the gateway answers by
  re-announcing, which needs a protocol change and is planned to land before the
  safe-to-scale gate; (ii) a session-match guard and a refusal counter for the
  `accepted=false` disconnect; (iii) a server test that runs two overlapping
  `NotifyStreamStatus` handlers for one session (none was found in
  `tests/unit/server`; the gateway's per-key replacement relies on the server
  converging when a `CONNECTED` and a `DISCONNECTED` for one session overlap,
  INFERRED from the code, not run); (iv) alerts for pending
  stuck, in-flight saturated and the `at_capacity` loss (the `code="encode"`
  alert and the pre-seeding of the `encode` and `exception` values have shipped);
  (v) refusing at the edge an agent id with a control character or a comma,
  which the server already refuses.

---

### Planned stop

A planned stop (`application:stop/1`, which the release runs on SIGTERM: `docker
stop`, `systemctl stop`) tells the server about every session the gateway gives up
(#5695). Before the processes stop (`yuzu_gw_app:prep_stop/1`), within one budget,
`shutdown_flush_budget_ms` (20 s by default):

1. Proxied `Register` and inventory calls are refused `UNAVAILABLE`, so agents
   register through another gateway; no registration replay runs; the
   held-notification cap is raised by twice the sessions held.
2. The agent listeners are suspended (Ranch keeps the established connections;
   new ones are refused) after the memory shedder is stopped, so nothing resumes
   them. The router stops taking commands, and in-flight commands get up to 3 s
   (or 30% of the budget) to finish.
3. Every session is ended through its own agent process, which closes its stream
   and sends the `DISCONNECTED` notice with the session's stream home id (the
   server matches a `DISCONNECTED` to the placement by it; it is kept by the
   agent process and its row in the owner table, not by the routing table). Up
   to 5 s (or 40% of the budget) for them to finish. An agent process that is
   restarted after a crash during the stop sends its session's `DISCONNECTED`
   and stops: its re-registration is refused (`stopping`), so no session comes
   back, and no session gets a second `DISCONNECTED`.
4. The heartbeat buffer is flushed.
5. Every held notification is sent, whatever the breaker state, 64 at a time,
   until none is left or the budget ends. What is left is counted in
   `yuzu_gw_upstream_notify_lost_total{reason="shutdown"}` and named in one WARN
   (`Planned stop: <n> stream-status notification(s) sent, <m> not sent by the
   flush deadline`); a failed send is not retried. A notification the server
   refused (`acknowledged=false`) and that waits for a resend is sent here if it
   is a `DISCONNECTED`, and dropped if it is a `CONNECTED` (counted
   `reason="shutdown"`); a refusal during the flush is not resent
   (`reason="unacknowledged"`). Later notifications are counted, not sent.

The `/metrics` endpoint keeps answering through the drain and the shutdown of
the processes, and is stopped last (`yuzu_gw_app:stop/1`). Before #5695 it was
left to the application master's final clean-up, which killed the process that
owns its listening socket under it, and every stop logged about 20 crash
reports and as many supervisor reports from the inets `httpd_acceptor`
(`noproc` on `link`); the scale suite's `planned_stop` case counted 67 at 500
agents, and counts 0 now (it fails on any).

Measured with a mocked server: 100 sessions, 100 `DISCONNECTED` notices delivered
before `application:stop/1` returned (0 before #5695: the drain ran after the
processes were gone); with a server that never answers, the stop returned 1.5 s
after a 1.5 s budget and counted all 100 as lost.

**Stop timeout coupling.** The budget must fit inside the container's or unit's
stop timeout, with room for the processes to stop after it. Docker's default is
10 s before SIGKILL, so every shipped compose file sets `stop_grace_period: 40s` on
the gateway service, and `deploy/systemd/yuzu-gateway.service` sets
`TimeoutStopSec=40`. Raise them together with `shutdown_flush_budget_ms`. A SIGKILL,
a crash or a stop that outlasts the timeout sends nothing: the server keeps those
sessions listed as online until the agents register again. At 5,000 sessions and
50 ms per server call the flush takes about 4 s (64 at a time); a server at 200 ms
per call needs about 16 s, close to the default budget (arithmetic, not measured at
that scale). A server batch call ("this
gateway is going away; these sessions are gone") would make it one call; it is not
implemented.

### When an agent's owner process crashes

Each agent session is held by one Erlang process on the gateway, its owner
(`yuzu_gw_agent`). Owners do not crash in normal operation; when one does (a
gateway defect, or an operator killing it), the gateway does what the agent's
own reconnect would do, faster, and without dropping the agent where it can
avoid it (#5695):

1. **The supervisor restarts the owner.** `yuzu_gw_agent_sup` restarts an owner
   that ended abnormally (its children are `transient`); an owner that ends
   normally (the agent disconnected, a refused registration) or is shut down (a
   planned stop) is not restarted.
2. **The restarted owner sends the `DISCONNECTED`** for the session its
   predecessor held, with the predecessor's stream home id, so the server stops
   showing the agent as connected through a process that no longer exists.
   Before #5695 nothing told the server: it kept the agent listed as connected
   until the agent itself reconnected, which took about 54 s in an independent
   tester's runs (the agent's next heartbeat was refused, then it registered
   again). The session's details survive the crash in the owner table (an ETS
   table owned by `yuzu_gw_sup`, one row per owner, written when the session is
   set up and removed when the owner ends for good). Exactly one process sends
   a session's `DISCONNECTED`: the owner itself when it ends the session, or
   its successor after a crash.
3. **It tries to recover the agent.** The agent's Subscribe stream is a separate
   process that watches its owner; after an abnormal owner exit it waits up to
   5 s for the restarted owner to re-attach, and ends the stream otherwise. If
   the stream is still open, the restarted owner re-attaches, waits until the
   `DISCONNECTED` has reached the server (or been refused, or counted lost; a
   refused one is not sent again: its resend, and any resend of the
   predecessor's refused notices, is cancelled and counted
   `yuzu_gw_upstream_notify_unacked_ended_total{outcome="superseded"}`, so none
   reaches the server after the next step), registers the
   session again in the routing table, presents the same session to the server
   again (a `ProxyRegister` carrying the session id, as a registration replay
   does), and announces `CONNECTED` for it with the same stream home id. The
   agent keeps its connection and its session; commands reach it again at once.
   If the stream is gone, or any of these steps fails (the agent registered a
   newer session meanwhile, the server is unreachable, the server answers that
   another session holds the agent), the owner closes the stream and ends after
   the `DISCONNECTED`: the agent reconnects by itself.

   The agent's heartbeats stay admitted, on the connection the session is bound
   to, from the owner's death until the restarted owner has registered the
   session again or ended it. The registry drops a dead owner's session at
   once, and the restarted owner registers it again only after the
   `DISCONNECTED` has settled, which with hundreds of owners killed at once
   waits behind the other notices (up to about 0.4 s for 500 on a 16-core
   host). Heartbeat admission therefore also accepts a session whose owner, in
   the owner table, is dead or is a restarted owner recovering it (not one
   being ended, and not one superseded by a newer session of the agent). A live
   owner missing from the registry because the registry itself restarted is not
   covered: those heartbeats still fail closed, so the agent registers again. Before this, a heartbeat that fell in the gap was
   answered `NOT_FOUND`, and the agent dropped the stream the owner was
   recovering and registered a new session: 1 to 3 of 500 killed owners per run
   at 5,000 agents.
4. **A crash loop gives up.** One owner may be restarted at most 3 times within
   60 s. The next restart sends the `DISCONNECTED` if it was not already sent,
   closes the stream and ends, logging one WARN (`owner process restarted more
   than 3 times in 60 s; giving up`) with the agent id.
5. **A crash of most of the fleet's owners escalates.** The supervisor's restart
   intensity is shared by every owner: `agent_restart_intensity` restarts
   (default 2000) within `agent_restart_period_s` (default 10). An induced loss
   of 10% of a 5,000-agent gateway's owners stays below it; a fault that crashes
   more than 2000 owners within 10 s is a fault of the gateway, and the agent
   supervisor stops. Every owner still running sends its session's
   `DISCONNECTED` on the way down and its stream closes, so those agents
   reconnect. The gateway supervisor starts a new agent supervisor, which
   restarts an owner for every session left without one (it sends that
   `DISCONNECTED` and recovers the session if its stream is still open). If the
   fault persists, the gateway supervisor's own limit (10 restarts in 60 s)
   stops the application and the container or systemd unit restarts the
   gateway. Raise `agent_restart_intensity` for a gateway that holds far more
   than 5,000 agents (about 40% of its agents keeps the same margins).

What is lost: commands that were in flight at the crash. After an exception
the dying owner answers their callers `agent_disconnected`; after a kill
nothing can, and the router ends them at their timeout (300 s by default). The
agent's replies to them arrive at the restarted owner and are dropped.

Each restart writes the usual crash or supervisor report (one per crash,
redacted) and one line naming the outcome. The outcomes are counted in
`yuzu_gw_agent_owner_restarts_total{outcome}`: `recovered`,
`disconnected_only`, `gave_up`. `YuzuGatewayAgentOwnerCrashLoop` fires for 30
minutes after a give-up; a recovered restart raises no alert.

Measured (EUnit, mocked server): a killed owner's `DISCONNECTED` reached the
server 0.1 ms after the kill and the session was `CONNECTED` again 0.06 ms
later, with a command reaching the agent on the same stream. Scale suite
(`owner_kill`, 500 agents, 50 owners killed at once): 50 `DISCONNECTED`
received, all 50 sessions recovered within 22 ms, no agent reconnected, every
command to them answered, no supervisor restart; at 5,000 agents with 500
owners killed at once, all 500 recovered within 147 ms, the same way. On the
code before #5695 the 500-agent run received 0 `DISCONNECTED` and every one of
the 50 agents had to reconnect.

## Building and Testing

### Prerequisites

- Erlang/OTP 28.4 or any later 28.x (OTP 29 is not yet supported; `meson setup` skips the gateway with a warning on any other release)
- rebar3

The `rebar3` commands below run on whichever `erl` is first on PATH and do not check its
version. Run `source scripts/ensure-erlang.sh` from the repository root first to put the
pinned release on PATH.

### Build

```bash
cd gateway
rebar3 compile
```

### Run Tests

```bash
cd gateway
rebar3 ct --dir apps/yuzu_gw/test/ct
```

To run a specific test suite:

```bash
rebar3 ct --dir apps/yuzu_gw/test/ct --suite yuzu_gw_integration_SUITE
```

### Create a Release

```bash
cd gateway
rebar3 release
```

The release is written to `_build/default/rel/yuzu_gw/`.

### Production Release

```bash
cd gateway
rebar3 as prod release
```

Production releases include the Erlang runtime (`include_erts: true`) for
self-contained deployment.

### Run the Release

```bash
_build/default/rel/yuzu_gw/bin/yuzu_gw foreground
```

### Interactive Shell (Development)

```bash
cd gateway
rebar3 shell
```

This starts the gateway with all applications loaded, useful for debugging.

### Dependencies

| Dependency | Version | Purpose |
|---|---|---|
| cowboy / cowlib / ranch | 2.21.0 / 2.22.0 / 2.3.0 | HTTP/2 server and listener behind the gateway's own gRPC layer (`yuzu_grpc*`) |
| gun | 2.8.0 | HTTP/2 client behind the upstream gRPC client (`yuzu_grpc_client`); needs cowlib 2.22.0 or later (pinned explicitly so the lock cannot resolve a cowlib below 2.22.0) |
| ctx | 0.6.0 | The request-context type of the gRPC layer |
| gpb | 4.21.7 | Protobuf compiler and runtime |
| telemetry | 1.3.0 | Metrics event API |
| prometheus | 4.11.0 | Prometheus exposition |
| prometheus_httpd | 2.1.2 | HTTP endpoint for Prometheus scraping |
| recon | 2.5.5 | Production introspection |

Test-only dependencies (loaded in the `test` profile):

| Dependency | Version | Purpose |
|---|---|---|
| meck | 0.9.2 | Mocking framework |
| proper | 1.4.0 | Property-based testing |

---

## Gateway Clustering

> **Status: cluster FORMATION implemented (HA WS-4 `#4555`, ADR-2002 §7b);
> adjacency/load-shedding/latency-redistribution below remain PLANNED
> (Issue 7.1.1 / WS-4 4.4).**

Multiple gateway nodes now form a real distributed-Erlang mesh: each node
runs an always-on redial loop (`yuzu_gw_cluster_discovery`) that resolves
peer addresses — by default a DNS lookup on a configurable seed name
(`YUZU_GW_SEED_DNS_NAME`, default `gateway`, matching the reference Compose
service name — a scaled `docker compose up --scale gateway=N` needs zero
extra config), or an explicit `YUZU_GW_SEED_NODES` address list for a no-DNS
deployment — and connects to each via `net_kernel:connect_node/1`, forever,
on a fixed interval (no backoff). Every gateway replica shares one fixed
short name and is distinguished only by an address resolved at boot
(`YUZU_GW_ADVERTISE_ADDR`, auto-detected by default); nodes are otherwise
interchangeable. A node that finds no peers boots standalone anyway and
keeps retrying — cluster formation is fail-open, never a new way for a
discovery hiccup to become an agent-facing outage. See ADR-2002 §7b for the
full mechanism-choice record and `docker-compose.reference-gateway-cluster.yml`
for a runnable demo.

**Retry has no backoff, by design** (self-healing must stay prompt), which
also means a persistently misconfigured `YUZU_GW_SEED_DNS_NAME` causes every
node to re-query the seed name every 5s indefinitely — DNS query volume
scales linearly with cluster size. Bounded/negligible at the reference rig's
scale; if you operate a cluster large enough for this to matter against
shared DNS infrastructure, treat the redial interval
(`YUZU_GW_CLUSTER_REDIAL_INTERVAL_MS`) as a tuning knob.

Forming the mesh is what makes HA WS-4 4.3a's per-agent cross-node `pg`
routing (agents connecting to a *different* node than the one dispatching a
command) actually take effect — before `#4555`, that routing code was
component-complete but inert, since `pg` group membership only replicates
across *connected* nodes.

**Not yet implemented** — the adjacency table, load-shedding, and
latency-based redistribution features below, which build ON TOP OF the mesh
`#4555` forms, remain the rest of WS-4 4.3 and 4.4:

> **Note:** the `cluster_id` config key (see [Configuration](#configuration))
> is a separate, logical trust-zone/region identifier — a database key for
> the routing directory (HA WS-4 4.1, ADR-2002 §7) — distinct from
> `YUZU_GW_SEED_DNS_NAME` above, which is what to *resolve* to find peers.
> Two gateway nodes can share a `cluster_id` without being meshed, or (in a
> misconfiguration) be meshed without sharing one — the mesh and the logical
> cluster identity are independently configured.

### Planned Features

**Adjacency table:** Each gateway node maintains a routing table mapping agent
IDs to the owning node. When a command targets an agent on a different node,
the router forwards it via Erlang distribution.

**Load shedding via GOAWAY:** When a gateway node is overloaded, it sends
HTTP/2 GOAWAY frames to agents, causing them to reconnect. A load balancer
directs them to less-loaded nodes.

**Agent absorption:** When a gateway node shuts down (planned or crash), its
agents reconnect and are absorbed by the remaining nodes. The adjacency table
is updated via Erlang's node monitoring (`net_kernel:monitor_nodes/1`).

**Latency-based redistribution:** Agents periodically report their round-trip
latency to the gateway. If a closer node is available, the agent is migrated
via a controlled GOAWAY + reconnect cycle.

**Stability mechanisms:**
- Cooldown period after redistribution to prevent oscillation.
- Hysteresis thresholds -- an agent is only migrated if the latency improvement
  exceeds a configurable minimum.
- Rate limiting on GOAWAY frames to prevent thundering herd.

---

## Prometheus Metrics

**Status: PARTIALLY IMPLEMENTED**

The gateway exposes Prometheus metrics on a configurable HTTP port (default:
9568). The `yuzu_gw_telemetry` module defines telemetry events, and
`yuzu_gw_gauge` periodically emits gauge values.

### Available Metrics

Names, types, and labels below are taken from the emitting source
(`gateway/apps/yuzu_gw/src/yuzu_gw_telemetry.erl`) and match the canonical
gateway list in [`docs/grafana/README.md`](../grafana/README.md). Only metrics
that are actually emitted are listed.

| Metric | Type | Description |
|---|---|---|
| `yuzu_gw_agents_current` | gauge | Agents currently connected to this gateway node (label `node`) |
| `yuzu_gw_agents_connected_total` | counter | Total agent connections since startup (label `node`) |
| `yuzu_gw_agents_disconnected_total` | counter | Total agent disconnections (label `node`) |
| `yuzu_gw_commands_dispatched_total` | counter | Commands dispatched to agents (label `plugin`) |
| `yuzu_gw_commands_timed_out_total` | counter | Commands that timed out before a response |
| `yuzu_gw_commands_dropped_backpressure_total` | counter | Commands dropped because an agent's send buffer was full |
| `yuzu_gw_stream_write_errors_total` | counter | Agent stream write errors |
| `yuzu_gw_command_duration_ms` | histogram | Command dispatch duration in ms (labels `plugin`, `status`) |
| `yuzu_gw_agent_session_duration_ms` | histogram | Agent session duration in ms (label `node`) |
| `yuzu_gw_upstream_rpc_duration_ms` | histogram | Upstream (gateway→server) RPC latency in ms (label `rpc_name`) |
| `yuzu_gw_upstream_rpc_errors_total` | counter | Upstream RPC errors (labels `rpc_name`, `code`). `code` is the gRPC status number the server answered (`"16"` and so on) or, for a failure before any status, one of these words: `closed`, `econnrefused`, `timeout`, `connection_lost` (the call's connection closed or went away, since #5695), `stream_error` (the server reset that one call), `too_many_streams` (the gateway's own HTTP/2 client did not open the stream, because the connection was at the server's concurrent-stream limit; nothing was sent. Counted as `stream_error` before this was told apart), `protocol`, `response_too_large`, `invalid_metadata`, `no_channel`, `exception`, `encode`, `other`, or `{tls_alert,<Alert>}` for a TLS alert (for example `{tls_alert,certificate_required}`). Alerts keyed on `code="16"` or on `yuzu_gw_upstream_tls_handshake_failures_total` are unchanged |
| `yuzu_gw_upstream_rpc_errors_total{code="exception"}` | counter series | An exception out of the client or transport. It counts against the circuit breaker on the `Register` and `ProxyInventory` call paths, a stream-status notification worker (while the breaker is closed), the half-open notification probe and a registration replay; a guardian forward and the heartbeat buffer's own flush do not feed the breaker. Pre-seeded to 0 for `register`, `inventory`, `notify_stream`, `guardian` and `batch_heartbeat`. |
| `yuzu_gw_upstream_rpc_errors_total{code="encode"}` | counter series | A request that failed in the gateway's own encoder, including one over 4194304 bytes: local, never sent, no breaker effect. Pre-seeded to 0 for `register`, `inventory`, `notify_stream` and `guardian`; `batch_heartbeat` has no `encode` series, because a marshal failure on the heartbeat buffer's flush is counted as `code="exception"` and is not covered by the `YuzuGatewayUpstreamEncodeErrors` alert. That alert fires at about ten increases in 10 minutes (`increase()` is extrapolated). Other `code` values appear at their first occurrence. A `circuit_open` rejection never reaches the call and is not counted here. |
| `yuzu_gw_register_refused_total` | counter | `Register` calls the gateway edge refused before any upstream call (label `reason`, closed set, every value created at 0 at start): `agent_id_length`, the agent id was empty or longer than 256 bytes (`INVALID_ARGUMENT`); `owner_start_backlog`, as many agent sessions were being started as `owner_start_backlog_max` allows (`UNAVAILABLE`; the agent retries); `unknown`, not emitted today. No label is derived from agent data. Alert: `YuzuGatewayOwnerStartBacklogShedding` (refusals for `owner_start_backlog` in every 2-minute window for 3 minutes) |
| `yuzu_gw_owner_starts_inflight` | gauge | Agent sessions being started: a `Subscribe` has asked for the session and its registration is not yet decided. This is the number compared with `owner_start_backlog_max` before a `Register` is accepted; a session stays in it for as long as its `Subscribe` is still waiting. It can also include starts whose `Subscribe` stream has ended and that have not been removed yet (they are removed when the gateway reaches them, or, once more than two minutes old, when a later `Register` is checked against the bound). No labels. Sampled every `telemetry_gauge_interval_ms`. Well below the setting on a gateway that keeps up; a value that stays near the setting means the agent supervisor or the registry is behind (see `yuzu_gw_process_mailbox_len`) |
| `yuzu_gw_agent_stale_starts_total` | counter | Agent session starts abandoned before they registered: the `Subscribe` stream that asked for the session had already gone (the start waited longer than the agent did), or the gateway had stopped waiting for the session to register. Nothing was registered or announced to the server for them. A start whose record the gateway removes because it is old and its stream has ended is logged as a warning (`Removed N owner start record(s) ...`), and is counted here only if the session's process is started after that. A few during a fleet reconnect are normal; a steady rate means sessions are being started later than agents wait (see `yuzu_gw_process_mailbox_len{process="agent_sup"}` and `{process="registry"}`) |
| `yuzu_gw_registration_replay_total` | counter | Total registration replay attempts by the drip, any outcome. The drip runs after the upstream circuit breaker recovers, and when a heartbeat verdict lists sessions the gateway still holds |
| `yuzu_gw_registration_replay_queue_depth` | gauge | Agents still queued for registration replay, whether queued by a full replay or by a heartbeat verdict (0 = idle, label `node`). A non-zero value is normal while a replay runs: up to `upstream_replay_concurrency` (24) entries are replayed at once, each taking the `ProxyRegister` RPC time, so 5,000 agents at 50 ms per call take about 10 s, and a full replay counts every agent the node holds. A value that does not fall over longer than that points to a replay that is not draining (INFERRED). No alert rule ships for it. |
| `yuzu_gw_registration_replay_triggered_total` | counter | Registration replays started, by `trigger` (`heartbeat` = a heartbeat verdict listed sessions to replay (ones the server does not know, or knows but this replica cannot deliver to) and only those are replayed; `server_lost_state`, `notify_loss` and `manual` each replay every agent this node holds, see "What starts a full replay"). `breaker` is still exported and stays 0: a breaker recovery replays nothing (#5695). All series are created at 0 at start. |
| `yuzu_gw_heartbeat_unknown_truncated_total` | counter | `BatchHeartbeat` responses whose list of unknown sessions the server truncated at 4096. Sessions beyond the cap may be reported again by later heartbeats. Every occurrence is counted; the matching WARN is logged at most once per 60 s per heartbeat buffer process (the limit resets when that process restarts). |
| `yuzu_gw_heartbeat_verdict_dropped_total` | counter | Session ids named by a heartbeat verdict that were not queued for replay (label `reason`, closed set: `malformed` = not a usable session id, `not_local` = this node does not hold the session, `circuit_open` = the upstream circuit breaker is open, `queue_full` = the replay queue is at its cap, or the upstream process already holds more than 100 unhandled messages so the ids were not handed to it; the cap bounds only verdict appends, not the walk of a full replay). Every reason is created at 0 at start. Ids already queued, or replayed within the session guard window, are not counted. |
| `yuzu_gw_heartbeat_buffer_dropped_total` | counter | Heartbeat state the gateway's heartbeat buffer dropped instead of sending (label `reason`, closed set of six, all created at 0 at start: `buffer_full` = a heartbeat of a new session was dropped because the buffer held `max_heartbeat_buffer` sessions, or the oldest whole session was dropped because the buffer was still over `max_heartbeat_buffer_bytes` with no snapshot left to drop; `snapshot_oversize` = a single heartbeat larger than about 3 MiB was sent without its snapshot; `snapshot_evicted` = a retained snapshot was dropped, oldest first, because the buffer was over `max_heartbeat_buffer_bytes`; `heartbeat_oversize` = a heartbeat still larger than about 3 MiB after its snapshot was removed, or with more than 512 status tags, or with a status tag key or value over about 64 KiB or more than about 256 KiB of tag bytes in total (checked before the UTF-8 repair), was forwarded without its status tags; `heartbeat_invalid` = a heartbeat with a status tag that is not valid UTF-8 was forwarded with the invalid bytes replaced by replacement characters (the reason also counts tags removed because a tag was not a binary, and a heartbeat dropped for a bad or empty session id; see Heartbeat Batching); `chunk_rejected` = a single heartbeat the server rejected with a non-transient status was dropped). What is lost is older heartbeat state; for `heartbeat_oversize` the status tags of one heartbeat, for `heartbeat_invalid` only the invalid bytes, and for `chunk_rejected` one whole heartbeat. See [Heartbeat Batching](#heartbeat-batching). |
| `yuzu_gw_heartbeat_coalesced_total` | counter | Buffered heartbeats replaced by a newer heartbeat of the same session (unlabelled). Expected to rise while the server is unreachable. While a backlog is coalesced, the server's `yuzu_heartbeats_received_total{via="gateway"}` under-counts, because it counts the heartbeats the server received. |
| `yuzu_gw_upstream_notify_pending` | gauge | Stream-status notifications held because the in-flight limit is reached or the upstream circuit breaker is not closed; drained first in first out (0 = nothing held). The key of a half open probe in flight is not counted here (it is counted by `yuzu_gw_upstream_notify_inflight`), unless a newer notification for the same key has since been held, and the key still counts toward the `notify_pending_max` cap. The gauge can equal `notify_pending_max` without any loss, so do not alert on that; alert on `increase(yuzu_gw_upstream_notify_dropped_total{reason="at_capacity"}[5m]) > 0`. Label `node`, created at 0 at start. Counts the current upstream client process only |
| `yuzu_gw_upstream_notify_inflight` | gauge | NotifyStreamStatus workers tracked by this gateway process (at most 10). Label `node`, created at 0 at start. Counts the current upstream client process only: workers of a previous process after an upstream client restart are not counted |
| `yuzu_gw_upstream_notify_coalesced_total` | counter | Held stream-status notifications replaced by a newer event for the same agent session and stream home, or a failed probe notification superseded by one. Unlabelled, created at 0 at start. It measures suppression, not delivery: an identical repeated `CONNECTED` also counts |
| `yuzu_gw_upstream_notify_dropped_total` | counter | Stream-status notifications lost at admission because the pending store was at its cap: a new key is admitted only while the held keys plus the key of a half open probe in flight stay below `notify_pending_max` (label `reason`, closed set `at_capacity` and `unknown`, both created at 0 at start; `unknown` catches an unexpected value and is not emitted today). The value `circuit_open` is retired: a notification that arrives while the breaker is not closed is held, and only an older gateway still exports it. It does not count delivery loss after admission (a failed or killed worker, a gateway stop) |
| `yuzu_gw_cluster_peers_resolved` | gauge | Peer addresses found by the cluster-formation redial loop's most recent tick (label `node`; HA WS-4 `#4555`). 0 is expected for a genuinely single-node deployment. |
| `yuzu_gw_cluster_peers_connected` | gauge | Distribution-connected peer nodes as of the most recent redial tick (label `node`; `#4555`). Compare against `peers_resolved` — a sustained gap most often means a distribution-cookie mismatch across replicas. |
| `yuzu_gw_cluster_connect_failures_total` | counter | Total `net_kernel:connect_node/1` failures from the redial loop (`#4555`). |
| `yuzu_gw_cluster_address_cap_exceeded_total` | counter | Total times the lifetime distinct-address cap (`cluster_max_lifetime_addrs`) refused a never-before-seen address (`#4555` review round 2). Any non-zero value should be investigated immediately — it means the seed DNS name is returning an unexpectedly large or rotating/hostile answer set. |
| `yuzu_gw_heartbeat_rejected_total` | counter | Agent `Heartbeat` calls rejected before buffering because no usable session binding exists (label `reason`, closed set: `unknown_session` = the session is not held by this node, `no_connection` = no connection key to compare, `registry_unavailable` = the session index does not exist). Every reason is created at 0 at start. The agent re-registers on the `NOT_FOUND` answer when its build includes the reconnect fix (see the gateway manual); older agents only log it. A held session whose heartbeat arrived on a different connection is counted in the next row instead. See [Heartbeat admission](#heartbeat-admission). |
| `yuzu_gw_heartbeat_session_mismatch_total` | counter | Agent `Heartbeat` calls rejected because the session is held by this node but the call arrived on a different connection than the one that opened it (label `event`, always `security`, for SIEM routing; created at 0 at start). Also rises when an HTTP/2 proxy between agents and the gateway spreads one agent's calls over several connections. A rise of one per affected agent is expected when an agent's connection is replaced while its session is still held (observed with an injected GOAWAY, a test-only trigger; not observed with an abrupt close or a gateway restart). There is no audit row (the sender of a rejected heartbeat is not a resolved principal): the counter and a rate-limited summary log line are the signal. |
| `yuzu_gw_inventory_rejected_total` | counter | Agent `ReportInventory` calls refused before forwarding, and before taking an upstream permit, because no session is held on the calling connection (label `reason`, closed set: `unknown_session`, `no_connection`, `registry_unavailable`, and `connection_mismatch`, which is counted here rather than in the `event="security"` family). Every reason is created at 0 at start. The agent retries on its next sync tick. See [Heartbeat admission](#heartbeat-admission). |
| `yuzu_gw_grpc_origin_ignored_total` | counter | gRPC calls on a listener configured as behind a proxy whose claimed client address was not used (labels `mode` = `proxy_protocol` or `forwarded_for`, `reason` = `untrusted_source`, `no_claim` or `bad_claim`). The call is served either way: for `untrusted_source` it is attributed to the TCP peer, for `no_claim` and `bad_claim` it is sent upstream with no observed address (empty `gateway_observed_peer`; the server records `origin_observed=false`). Created at 0 for every pair at start; no listener label. See [Client addresses behind a proxy](#client-addresses-behind-a-proxy) and [Origin counters](#origin-counters). |
| `yuzu_gw_grpc_dropped_data_bytes_total` | counter | Request bytes the gRPC layer discarded in a state that must not run a handler (label `reason`, closed set: `extra_request_data` = a second message on a unary call, `stream_ended` = data after the stream's status). |
| `yuzu_gw_upstream_calls_dropped_total` | counter | Proxied `Register` or inventory calls not sent because the caller's deadline passed while it waited for a permit, or left too little time (250 ms) to make the call (label `rpc_name`, closed set `register` and `inventory`, both created at 0 at start). Nothing is sent for them, so no server session is created. Before #5695 it counted queued calls of callers that had exited. |
| `yuzu_gw_upstream_permits_held` | gauge | Upstream call permits held now, by `class` (`register`, `replay`, `inventory`; created at 0). `register` and `replay` share one pool (see "Upstream call permits") |
| `yuzu_gw_upstream_permits_waiting` | gauge | Callers waiting for a permit now, by `class`. Non-zero for `register` or `inventory` means every permit of the pool is held |
| `yuzu_gw_upstream_permit_limit` | gauge | Permits in force, by `class` (`replay` is the most of the register pool a replay may hold): the configured size, or less when the server's stream limit leaves less room (see "How the gateway sizes its upstream calls") |
| `yuzu_gw_upstream_server_max_streams` | gauge | Concurrent streams the server allows on the gateway's upstream connections together, as it declared them (`SETTINGS_MAX_CONCURRENT_STREAMS`, summed over the connections). Created at 0; 0 also means nothing is known (no connection up) or the server declared no limit, and then the configured permit sizes apply. No label: the gateway makes its upstream calls on one channel |
| `yuzu_gw_upstream_permit_refused_total` | counter | Permits refused, by `class` and `reason` (`queue_full`, `wait_too_long`, `deadline`, `stopping`; every pair created at 0). The agent is told `UNAVAILABLE` and retries |
| `yuzu_gw_upstream_permit_wait_seconds` | histogram | Seconds a granted permit was waited for, by `class` |
| `yuzu_gw_registration_replay_outcomes_total` | counter | Registration replay entries by `outcome` (`adopted`, `superseded`, `rejected`, `failed`, `skipped`, `aborted`; created at 0) |
| `yuzu_gw_registration_replay_last_duration_seconds` | gauge | Seconds the last finished registration replay took (0 until one finished). Measured with a mocked server: 2,000 agents at 10 ms per call in 0.94 s, 24 in flight |
| `yuzu_gw_upstream_notify_lost_total` | counter | Stream-status notifications lost, by `event` (`connected`, `disconnected`) and `reason`: `at_capacity` (refused at a full store), `evicted` (a held `CONNECTED` evicted for a `DISCONNECTED`; a full replay re-sends it), `rejected` (a bad-request answer or an encode failure), `crashed` (the send's worker died without a result), `shutdown` (left by a planned stop's flush). Every pair created at 0 |
| `yuzu_gw_upstream_notify_requeued_total` | counter | Stream-status notifications whose send failed and that were held again to be retried |
| `yuzu_gw_upstream_notify_pending_hwm` | gauge | Most stream-status notifications held at once over the last one to two minutes |
| `yuzu_gw_upstream_notify_pending_max` | gauge | The held-notification cap in force (`notify_pending_max`) |
| `yuzu_gw_upstream_backpressure_seconds_total` | counter | Seconds during which the path to the server was backed up: at least one lane saturated (a live `Register` or inventory report waiting for a permit, all 10 stream-status notification slots held, or all 50 Guardian forward slots held, the full limit and not a drain window the gateway has lowered). `rate()` of it is the backpressure duty cycle, 0 to 1. Sampled every 100 ms. See "Slow server" |
| `yuzu_gw_upstream_lane_saturated_seconds_total` | counter | The same, per lane (label `lane`: `permits` (`serial` before #5695), `notify`, `guardian`; all three created at 0 at start). The lanes overlap, so never add them: the figure for the gateway as a whole is the counter above |
| `yuzu_gw_upstream_backpressure_duty_cycle` | gauge | The backpressure duty cycle over the last 60 s, 0 to 1. Reads low for the first minute after a start (the missing seconds count as not saturated) |
| `yuzu_gw_upstream_slow` | gauge | 1 when the duty cycle above is 0.5 or more (a slow server, as this gateway sees it), else 0. Not a readiness input |
| `yuzu_gw_guardian_forward_accepted_total` | counter | Guardian forwards admitted to the hold store. A refusal at admission is never counted here. A report recovered after a counter repair or a restart may never have been counted here (it ends delivered or given up without an accepted count), so the balance in "Guardian forward hold" can read above this counter by one for each. Created at 0 |
| `yuzu_gw_guardian_forward_delivered_total` | counter | Held forwards the server answered as delivered (`acknowledged=true`; not proof that it stored the event: a report the server can never store is acknowledged and counted on the server), and removed from the store. Created at 0 |
| `yuzu_gw_guardian_forward_retried_total` | counter | Sends that failed and were held again, by `reason` (`transport`, `timeout`, `status`, `unacknowledged`, `stream_limit`, `crashed`; all created at 0) |
| `yuzu_gw_guardian_forward_returned_total` | counter | Guardian forwards the gateway gave up on and handed back to the agent, by `reason` (`ttl`, `attempts`, `poison`, `crashed`, `queue_full`, `bytes_full`, `agent_full`, `peer_full`; all created at 0). The first four end a forward the gateway had accepted, the last four refuse one at arrival (never accepted). Only an agent that keeps its own copy sends the report again. See "Guardian forward hold" |
| `yuzu_gw_guardian_forward_lost_total` | counter | Guardian forwards the gateway gave up on for good, by `reason` (`rejected`, `too_large` (a report over 128 KiB), `unavailable`, `no_custody`, `no_custody_refused`; all created at 0). `rejected` and `no_custody` end a forward the gateway had accepted; `too_large`, `unavailable` and `no_custody_refused` are refusals at admission (never accepted). The two `no_custody` reasons are the give-ups for an agent that answered a gateway signal with a failure and so keeps no copy (every agent before a later agent release that keeps a copy); keep them off a page until your agents carry it. Any increase means a Guardian event did not reach the server and sending it again cannot work. See "Guardian forward hold" |
| `yuzu_gw_guardian_forward_recovered_total` | counter | Held forwards indexed again after the upstream process restarted, in flight or not, and held events found without a queue entry after a repair of the hold's counters (a session killed between adding an event and waking the upstream process), so it rises after a repair with no restart. A recovered report may never have been counted accepted, and one whose wake-up was still on its way is counted although nothing was lost. Created at 0 |
| `yuzu_gw_guardian_forward_dropped_total` | counter | Retired, superseded by `yuzu_gw_guardian_forward_returned_total` and `yuzu_gw_guardian_forward_lost_total`: kept and created at 0 (`reason` `circuit_open`, `at_capacity`) so a dashboard that reads it does not break, but no longer incremented |
| `yuzu_gw_guardian_forward_held` | gauge | Guardian forwards held now. A restart of the gateway discards them uncounted: before a planned restart, wait for 0 here and on `yuzu_gw_guardian_owed_agents` |
| `yuzu_gw_guardian_forward_held_bytes` | gauge | Bytes held now (the encoded size of each held frame, not resident memory) |
| `yuzu_gw_guardian_forward_oldest_age_seconds` | gauge | Age of the oldest held forward |
| `yuzu_gw_guardian_owed_agents` | gauge | Agents the gateway owes a replay of their Guardian reports, not yet asked or with a replay out (see "Owed agents" in the hold section); falls when the agent confirms its replay complete, is absent for ten minutes or answers a signal with a failure that says it keeps no copy; 0 when none |
| `yuzu_gw_guardian_owed_unanswered_agents` | gauge | Owed agents that have gone three replays or more without an answer; each is still asked again, after a backoff of up to five minutes |
| `yuzu_gw_guardian_no_custody_agents` | gauge | Agents that answered a signal with a failure and are no longer asked or held this session: they keep no copy of their reports |
| `yuzu_gw_guardian_owed_oldest_age_seconds` | gauge | How long the longest-owed agent has been owed |
| `yuzu_gw_guardian_signal_sent_total{signal}` | counter | `hold` and `replay` commands written to an agent's session, by `signal` (`hold`, `replay`; created at 0) |
| `yuzu_gw_guardian_signal_resent_total{signal}` | counter | The signals above that were repeats: a `hold` every 60 s after the first until the agent answers `held`, a `replay` asked again after an earlier one went unanswered or was answered `busy` (created at 0) |
| `yuzu_gw_guardian_signal_not_sent_total{reason}` | counter | A signal that could not be sent, by `reason` (`no_session`: the row is kept and deleted only after 10 minutes without a session; `not_streaming`: the gateway sends again; `stale`: the signal reached a streaming session and its row no longer wanted exactly that signal (the row had moved on and no longer names that hold or ask, that session had already written that hold, or the row is in a state that wants no signal); it is dropped and not sent again by this count; created at 0) |
| `yuzu_gw_guardian_acks_sent_total` | counter | Report refs of `ack` commands written to an agent's session (the stream can still drop one under backpressure; created at 0) |
| `yuzu_gw_guardian_acks_dropped_total{reason}` | counter | Report refs never acknowledged, by `reason` (`node_cap`, `no_session`, `not_streaming`; created at 0). No report is lost by it: the agent keeps its copy |
| `yuzu_gw_guardian_signal_replies_dropped_total` | counter | Replies to a gateway-sent signal that changed nothing, not forwarded and not counted as orphans: an answer to a signal the row has since replaced, a success with another word, a failure that does not say the agent keeps no copy |
| `yuzu_gw_guardian_holds_acked_total` | counter | Holds an agent answered with `held`, for the hold its row names (created at 0) |
| `yuzu_gw_guardian_signal_unanswered_total` | counter | Replays that got no answer within the timeout; the row goes back to owed and the agent is asked again later (a row is never deleted for it) |
| `yuzu_gw_guardian_replay_answered_total{answer}` | counter | Agent answers to a replay: `done`, `unclean` (done, but a report was given up again meanwhile) and `busy` (created at 0) |
| `yuzu_gw_guardian_no_custody_total` | counter | Agents that answered a signal with a failure: they keep no copy of their reports (created at 0) |
| `yuzu_gw_guardian_replay_gate` | gauge | Why replays go or not, one series per `reason`, 1 on the current one: `open`, `stopping`, `breaker`, `no_recent_success`, `shared_failure` (one probe replay every 30 s), `no_table`; read in the same evaluation as the gate (once a second) |
| `yuzu_gw_guardian_sessions_without_peer_key` | gauge | Agent sessions that sent a Guardian report and have no per-address key, so the per-address share does not bound them, by `cause` (`placeholder`: the address is the placeholder a trusted proxy leaves; `unparsed`: text that is not an address); counted every 30 s over live sessions, 0 when the share is off |
| `yuzu_gw_guardian_replay_reserved` | gauge | Agents whose replay is out, each counted as a full tail against the hold's bounds when the gateway decides whether another replay may go (admission does not set that room aside): the count of rows in that state (0 when none) |
| `yuzu_gw_guardian_forward_window` | gauge | The live number of Guardian forwards allowed in flight (the drain window) |
| `yuzu_gw_session_limit_rejected_total` | counter | Registrations refused because one connection already holds the configured number of agent sessions, pending plus live (`max_sessions_per_connection`, default 8). Unlabelled, created at 0 at start. A `Register` over the cap is answered `UNAVAILABLE` (14); a `Subscribe` over the cap is also answered `UNAVAILABLE` (14) and is counted the same. A stock agent holds one session per connection (INFERRED), so a rise points to an L4 balancer, forwarder or client that carries several agents on one connection; see "Per-connection session cap" under Configuration. |
| `yuzu_gw_mgmt_auth_rejected_total` | counter | Management-listener (`:50063`) streams refused by the peer authorization (the SPKI pin and/or, since #6016, the server identity and the serial deny-list), by `reason` (closed set: `pin_mismatch`, `missing_server_auth_eku`, `no_pins_resolved`, `no_pins_configured`, `bad_peer_cert`, `bad_pin_config`, `no_uri_san`, `identity_mismatch`, `identity_unresolved`, `revoked`, `revocation_unknown`, `revocation_stale`, `crl_revoked`, `internal_error`; all created at 0 at start). Alerts: `YuzuGatewayMgmtAuthRejected` (every reason but `pin_mismatch`), `YuzuGatewayMgmtPinMismatch`, `YuzuGatewayMgmtIdentityOutage` |
| `yuzu_gw_mgmt_crl_enforced` | gauge | 1 when a `mgmt_crl_source` is set, 0 when none is (no CRL check) |
| `yuzu_gw_mgmt_crl_loaded` | gauge | 1 when a verified CRL is held, 0 before the first one loads (every stream is then refused `revocation_unknown` under a source). Alert: `YuzuGatewayMgmtCrlNotLoaded` |
| `yuzu_gw_mgmt_crl_number` | gauge | The `cRLNumber` of the held CRL; 0 when none |
| `yuzu_gw_mgmt_crl_next_update_timestamp_seconds` | gauge | `nextUpdate` (Unix seconds) of the held CRL; 0 when none. Alert: `YuzuGatewayMgmtCrlStale` |
| `yuzu_gw_mgmt_crl_last_success_timestamp_seconds` | gauge | Unix seconds of the last successful read of the CRL source; 0 until then; not advanced by a failed fetch. Alert: `YuzuGatewayMgmtCrlRefreshStalled` |
| `yuzu_gw_mgmt_crl_revoked_entries` | gauge | Revoked serials in the held CRL; 0 when none |
| `yuzu_gw_mgmt_crl_rejected_total` | counter | CRLs not obtained or refused, by `reason` (closed set of fourteen: `malformed`, `unsupported`, `too_large`, `unverified`, `issuer_mismatch`, `validity_too_long`, `future_dated`, `replay`, `fetch_timeout`, `fetch_connect`, `fetch_tls`, `fetch_status`, `fetch_error`, `file_unreadable`; all created at 0 at start) |
| `yuzu_gw_mgmt_auth_admitted_total` | counter | Management-listener streams let in, by `method` (`identity` or `pin`; both created at 0 at start). Which path carries the traffic. `mgmt_peer_auth_mode` can move from `identity_or_pin` to `identity` only after real command traffic has moved `method="identity"` while `method="pin"` stood still; `pin` standing still on an idle gateway proves nothing (see [Authorizing the server by its identity](#authorizing-the-server-by-its-identity)) |
| `yuzu_gw_mgmt_auth_pin_unresolved_total` | counter | Management auth attempts during which at least one configured `mgmt_peer_pins` entry did not resolve (a typo'd fingerprint, or a pin file never readable since start). Counted in every mode that evaluates the pin, including `identity_or_pin` attempts the identity admits |
| `yuzu_gw_mgmt_pin_rotated_timestamp_seconds` | gauge | Unix time at which the pin watcher last published a different key for a `{cert_file, Path}` pin; 0 until the first such change in the process (created at 0 at start). Used by `YuzuGatewayMgmtPinMismatch` to stay quiet through a rotation |
| `yuzu_gw_cert_expiry_timestamp_seconds` | gauge | `notAfter` in Unix seconds of each configured certificate file, the earliest for a file with several certificates (labels `role` = `listener`, `listener_ca`, `upstream_client`, `upstream_ca`, `mgmt_peer_pin`; `name` = listener or channel name, or the pin file's name). Keeps the last value read if the file becomes unreadable; absent for a file never read, and while the file holds a certificate whose `notAfter` cannot be parsed. Alerts: the `YuzuGatewayCertificateExpir*` ladder |
| `yuzu_gw_cert_file_readable` | gauge | 1 when the latest read of every certificate file under that `role` and `name` parsed, 0 when a stat, read or parse failed. Alerts: `YuzuGatewayMgmtPinUnresolved` (`mgmt_peer_pin`), `YuzuGatewayCertificateFileUnreadable` (the other roles) |
| `yuzu_gw_process_mailbox_len` | gauge | Messages waiting in the mailbox of a named gateway process, labeled by `process` (closed set: `upstream`, `upstream_regulator`, `registry`, `router`, `heartbeat_buffer`, `agent_sup`, `pg`, `upstream_channel`, `logger`; all created at 0). Sampled every `telemetry_gauge_interval_ms`. Alert: `YuzuGatewayProcessBacklogged` (over 10,000 for 3 minutes) |
| `yuzu_gw_process_queue_wait_seconds` | gauge | How long a message sent to that process waited before it was handled (a probe's round trip each sample; while a probe is unanswered, the time since it was sent), labeled by `process` |
| `yuzu_gw_listener_connections` | gauge | Connections a gRPC listener holds (Ranch active connections), labeled by `listener` role (`agent`, `management`, `other`; all created at 0) |
| `yuzu_gw_listener_max_connections` | gauge | That role's `limits.max_connections`; no series without a ceiling (the default). Alert: `YuzuGatewayListenerNearConnectionCeiling` (over 90% for 10 minutes) |
| `yuzu_gw_mgmt_streams_inflight` | gauge | Calls the management listener is running a handler for |
| `yuzu_gw_router_fanouts_inflight` | gauge | Command fan-outs the router is tracking, set by the router whenever the number changes |
| `yuzu_gw_beam_ports` | gauge | Ports open in the gateway VM (each TCP connection is one). Alert: `YuzuGatewayFileDescriptorsNearLimit` (over 90% of either limit below for 10 minutes) |
| `yuzu_gw_beam_port_limit` | gauge | The most ports the VM can open (`+Q`) |
| `yuzu_gw_beam_fd_limit` | gauge | The open-files limit the VM found at start; no series where the VM does not report one |
| `yuzu_gw_beam_run_queue` | gauge | Processes waiting for a scheduler (`total_run_queue_lengths`) |
| `yuzu_gw_grpc_connections_closed_total` | counter | Connections the gateway's HTTP/2 server closed itself, labeled by `listener` role and `reason` (`idle_timeout`, `enhance_your_calm`, `protocol_error`; every pair created at 0); counted once per connection that had a call open. A memory-ceiling kill is counted in `yuzu_gw_grpc_connection_killed_total` |

The full set of gateway metrics (BEAM scheduler/memory gauges, fan-out and
queue-length histograms, circuit-breaker and cluster counters) is registered in
`yuzu_gw_telemetry.erl`; see [`docs/grafana/README.md`](../grafana/README.md)
for the canonical catalogue.

### Planned Metrics (Not Yet Implemented)

| Metric | Type | Description |
|---|---|---|
| `yuzu_gw_agent_migrations_total` | counter | Agents migrated between nodes |
| `yuzu_gw_goaway_sent_total` | counter | GOAWAY frames sent for load shedding |

(`yuzu_gw_cluster_nodes` — cluster size — is superseded by
`yuzu_gw_cluster_peers_connected` above, shipped with `#4555`; this node's
total cluster size is `peers_connected + 1`.)

### Scrape Configuration

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'yuzu-gateway'
    static_configs:
      - targets: ['gateway-host:9568']
    scrape_interval: 15s
```

---

## Reference

- `docs/erlang-gateway-blueprint.md` -- Full architecture blueprint with
  detailed process model, message flow diagrams, and design rationale.
- `proto/yuzu/gateway/v1/gateway.proto` -- GatewayUpstream protobuf definition.
- `gateway/config/sys.config` -- Default configuration.
- `gateway/config/vm.args.src` -- Erlang VM arguments (`.src` = env-substituted
  at boot; supplies the distribution cookie from `YUZU_GW_COOKIE`).
- `gateway/rebar.config` -- Build configuration and dependencies.
