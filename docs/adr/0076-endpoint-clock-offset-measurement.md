# ADR-0076: Endpoint clock offset, measured on the heartbeat and reported, never corrected

- **Status:** Proposed
- **Date:** 2026-12-08
- **Authors:** Mendon (platform block `0xxx`; see `docs/adr/README.md`)
- **Deciders:** Mendon. The decisions below were made in a design review on 2026-12-07, plus one
  ruling on 2026-12-08 (*Interaction with ADR-0073*).
- **Related:**
  - ADR-0073 (`0073-liveness-heartbeat-tag-deltas-topology-rpc.md`, Proposed): the heartbeat redesign
    that sends state tags as deltas. See *Interaction with ADR-0073*.
  - `docs/user-manual/device-management.md` "Endpoint clock offset": the operator description.
  - `docs/user-manual/network.md`: the network-quality tags, the nearest precedent for a measured
    heartbeat value that is absent rather than zero when unknown.
- **Code references:** at `DevNullLtd/Yuzu@2c7adeb7b5` (the branch base) plus this change.

## Context

A wrong endpoint clock breaks things that look unrelated to time: Kerberos refuses tickets beyond
5 minutes of skew, TLS rejects certificates that are "not yet valid", log and audit timelines from
different machines stop lining up, and scheduled work runs at the wrong moment. Endpoints are meant to
keep time with NTP or the Windows Time service, but nothing in Yuzu tells an operator when one has
not. Yuzu has no view of endpoint clocks at all.

The data needed is already on the wire. Every `HeartbeatRequest` carries the agent's `sent_at`, and
every `HeartbeatResponse` carries the responder's `server_time`. The gateway answers heartbeats
itself, stamping its own clock before anything is forwarded upstream
(`gateway/apps/yuzu_gw/src/yuzu_gw_agent_service.erl`, the `server_time` in the heartbeat reply); a
directly connected agent is answered by the server (`server/core/src/agent_service_impl.cpp`, the
`mutable_server_time` in `Heartbeat`). Timing the round trip turns that pair into an NTP-style offset
estimate at no extra network cost.

Yuzu is not a time service. Replacing NTP was considered and rejected (see *Rejected alternatives*).

## Decision

### D1. A health signal, never a correction

The agent measures and reports. Nothing sets, slews or adjusts any clock. The data model is kept
correction-ready (signed offset plus an uncertainty bound), so a future, separately decided resync
action could use it, but no such action is decided here (D12).

### D2. The reference is the heartbeat responder

The offset is measured against whatever answers the heartbeat: the gateway for an agent behind one,
otherwise the server. It is not measured against true time. Composing the chain (agent→gateway plus
gateway→server) waits for gateway self-measurement (D12); until then a gateway with a wrong clock makes
every agent behind it look wrong by the same amount, which D10 exists to catch.

### D3. The agent computes; the server stores and reads

The agent holds the samples, filters them and reports the estimate. The server never re-derives an
offset from `sent_at`: it cannot see the round trip, and a server-side computation would need
per-agent state on the server or the gateway.

### D4. The estimator

From each successful heartbeat:

    offset_ms      = t1_wall_ms + rtt_ms / 2 - server_time_ms   (positive: agent clock ahead)
    uncertainty_ms = rtt_ms / 2 + 1                             (+1 for millisecond granularity)

- `t1_wall_ms` is read immediately before the RPC, not reused from `sent_at`, which is stamped before
  the status tags are built and would bias the offset by the tag-building time.
- The round trip is timed on `steady_clock`, so a wall-clock step during the call cannot corrupt it.
- A rolling window of 8 usable samples; the estimate is the sample with the shortest round trip
  (ties go to the newer one), the filter NTP uses because it is least affected by asymmetric delay.
- A sample is unusable when the call failed, `server_time` is absent or not positive, the round trip
  is negative or over 2,000 ms, or the arithmetic would overflow. A sample older than 10 minutes on
  the monotonic clock is dropped.
- The window lives with the heartbeat thread's connection and starts empty on reconnect, because the
  new responder may be a different machine.

A per-beat window was chosen over an on-demand burst of several exchanges. A burst gives a better
single estimate but costs traffic and needs a trigger; it is planned as `clock.check` (D12).

### D5. Jump detection: detect, flush, report

Between two heartbeats the agent compares how far its wall clock moved with how far a
**sleep-inclusive** monotonic clock moved. A difference above 1,000 ms is a jump: the window is
flushed (its samples describe the old clock), the jump is counted and its signed size recorded.

The monotonic clock must keep counting through suspend, or waking a laptop would read as a forward
jump. Per OS, each confirmed against the platform documentation:

| OS | Clock | Why |
|---|---|---|
| Linux | `CLOCK_BOOTTIME` | `CLOCK_MONOTONIC` stops during suspend on Linux (clock_gettime(2)). |
| macOS | `CLOCK_MONOTONIC` | Continues to increment while the system is asleep (clock_gettime(3)). |
| Windows | `GetTickCount64` | Microsoft's Interrupt Time guidance names it for elapsed time that accounts for sleep or hibernation. |

An unsupported platform reports no jumps and no offset rather than a wrong one. Gradual correction
by a time service is far below the threshold and is not a jump.

### D6. Health bands: 5 s warn, 60 s critical, configurable (server, PR 2)

The server classifies `|offset|` into bands. 5 s warns well before Kerberos's 5-minute limit; 60 s is
critical. Both are server configuration, not agent constants.

### D7. The server keeps the latest value and emits band-change events (PR 2)

Latest offset and uncertainty per device, plus an event when a device changes band. No per-beat
history: the events are the history.

### D8. Split responsibility

The agent reports facts it alone can see (the estimate, jumps). The server owns interpretation
(bands, events, alerts), so thresholds change without an agent release.

### D9. Measure, store, read (PR 2)

The device page, a REST read and an MCP twin, gated on `Infrastructure:Read`. No write surface.

### D10. Label the responder and detect the suspect-gateway pattern (PR 2)

The server records which responder each offset was measured against. When most agents behind one
gateway are off by a similar amount, the gateway is the likely cause, and the server says so rather
than raising one alarm per agent.

### D11. On by default, with an off switch

`--clock-offset-disable` (`YUZU_AGENT_CLOCK_OFFSET_DISABLE`) stops both the measurement and the tags.
The cost is a few arithmetic operations and four short tags per beat.

### D12. Later, in order; resync undecided

1. Gateway self-measurement against the server, then composition (D2).
2. An on-demand `clock.check` burst, triggerable by an operator or an agentic worker.
3. A read-only time-sync posture plugin (which service, which source, its own reported state).

A resync action is **not decided**. If it is ever built it is a mutating action and goes through the
normal approval and capability-catalogue process.

### D13. Wire: four status tags, no proto change

| Tag | Value | Sent when |
|---|---|---|
| `yuzu.clock_offset_ms` | Signed offset, ms | The window holds a usable sample |
| `yuzu.clock_uncert_ms` | Uncertainty, ms | With the offset |
| `yuzu.clock_jumps` | Jumps since agent start | At least one jump |
| `yuzu.clock_last_jump_ms` | Signed size of the latest jump, ms | With the count |

**Absent, not zero:** no usable sample means no offset tag. `0` always means "measured as in step".
The jump count survives reconnects (it describes the endpoint, not the connection).

### D14. Never a security input

The value is self-reported by the agent. It must never feed authorization, certificate validation,
audit timestamps or any other trust decision. Server-authored time (for example the DB-clock authority
in the session store) is unaffected.

## Interaction with ADR-0073

ADR-0073 (Proposed) sends state tags as deltas and retires `yuzu.uptime_s` because it "changes every
beat by construction". `yuzu.clock_offset_ms` and `yuzu.clock_uncert_ms` also change by a few
milliseconds on almost every beat, so as state tags they would be re-sent every beat fleet-wide.
`yuzu.clock_jumps` and `yuzu.clock_last_jump_ms` change only on a jump and are ordinary state tags.

**Ruling (2026-12-08): ship as-is.** Today every tag is sent whole on every beat, so nothing changes in
cost now. When ADR-0073 is implemented, its tag-class table **must classify the two volatile clock
tags**, choosing one of:

- a **deadband**: the agent holds the reported pair until the offset moves by a set amount (for
  example 100 ms) or the uncertainty halves or doubles, which keeps them state tags that rarely change;
- the **interval class**, alongside `yuzu.perf_*` and `yuzu.net_*`, sent whole every beat.

Leaving them unclassified would make them the per-beat churn ADR-0073 was written to remove.

## Rejected alternatives

- **Replace NTP / set the clock from Yuzu.** Yuzu's heartbeat runs every ~30 s over a path with
  variable queuing; that is good enough to detect seconds of error, not to discipline a clock. Setting
  clocks is also a privileged, fleet-wide mutation that belongs to the OS time service.
- **Compute the offset on the server from `sent_at`.** Without the round trip there is no uncertainty
  bound, and the agent-to-server path through a gateway includes batching delay.
- **Timestamp every gateway interaction.** More samples, but it touches every message path for a
  signal the heartbeat already gives.
- **Periodic multi-sample bursts.** Better estimates at a steady traffic cost the fleet does not need
  for a health signal; kept as the on-demand `clock.check` (D12).
- **`steady_clock` for jump detection.** On Linux it does not count suspend, so every resume would be
  reported as a jump.

## Consequences

- Operators get a fleet-wide view of endpoint clock error with no new traffic (once PR 2 adds the
  read surfaces; PR 1 only produces the tags).
- The measurement inherits the responder's clock error. Gateways and servers must themselves be kept
  on NTP; the user manual says so.
- Asymmetric network delay biases the estimate by up to the reported uncertainty. The minimum-round-
  trip filter limits this; it cannot remove it.

## Delivery

| PR | Scope |
|---|---|
| 1 (this) | Agent: estimator, jump detection, the four tags, the off switch, unit tests, user manual. |
| 2 | Server: bands, latest value, band-change events, responder label and suspect-gateway pattern, device page, REST + MCP under `Infrastructure:Read`. |
| 3 | Prometheus fleet figures, an alert rule, a DEX jump observation. |
| later | D12 items. |

## Routed concerns

No routed-concern row names these files. The change is C++ in the agent core (`cpp-expert`,
`cpp-safety`), per-OS (`cross-platform`, and `docs/os-capability-matrix.md` for the per-OS clock), and
user-facing (`docs-writer`). PR 2 adds a REST route and MCP tool and so routes to the agentic-first and
access-control rows; PR 3 routes to the observability row.
