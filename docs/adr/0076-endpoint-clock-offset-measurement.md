# ADR-0076: Endpoint clock offset, measured on the heartbeat and reported, never corrected

- **Status:** Accepted (by merge of the PR that adds it, per `docs/agents/domain.md`, ADR Acceptance
  Convention; no further acceptance gate).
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
- **Code references:** drafted at `DevNullLtd/Yuzu@2c7adeb7b5`, plus this change.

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

The gateway's time is the Erlang runtime's `erlang:system_time`. The gateway release sets no `+C`
flag (`gateway/config/vm.args.src`) and ships on OTP 28, whose default time-warp mode is
`multi_time_warp` (checked on OTP 28.5: `erlang:system_info(time_warp_mode)`), in which Erlang system
time follows the host clock, steps included. Keeping the gateway host on NTP is therefore enough; a
first draft of this ADR said the opposite, from an older comment in `yuzu_gw_registry.erl` that
assumes `no_time_warp`. If the release ever pins `+C no_time_warp`, the gateway would keep the offset
it started with, and this paragraph and the user manual must change.

### D3. The agent computes; the server stores and reads

The agent holds the samples, filters them and reports the estimate. The server never re-derives an
offset from `sent_at`: it cannot see the round trip, and a server-side computation would need
per-agent state on the server or the gateway.

### D4. The estimator

From each successful heartbeat:

    offset_ms      = t1_wall_ms + rtt_ms / 2 - server_time_ms   (positive: agent clock ahead)
    uncertainty_ms = ceil(rtt_ms / 2) + hidden_sleep_ms + 2     (+2: three readings truncated to ms)

The uncertainty is a bound on the error at the time of the exchange when the network delay is the
same in both directions. `hidden_sleep_ms` is the sleep during the call that the steady clock missed
(sleep-inclusive round trip minus steady round trip, at most 100 ms, see below), added whole because a
sleep before the request left moves the responder's stamp by all of it. The +2 covers the agent's send time, the round trip and the responder's time each being truncated to
whole milliseconds; a first draft's +1 did not, and a simulation found it exceeded in about 1 in 600
exchanges with responder processing time included (governance, 2026-12-08).

- `t1_wall_ms` is read immediately before the RPC, not reused from `sent_at`, which is stamped before
  the status tags are built and would bias the offset by the tag-building time. The pre-call step
  check (D5) runs before it, on its own readings, because it may log and its time must not fall
  between the send-time reads.
- The round trip is timed on `steady_clock`, so a wall-clock step during the call cannot corrupt it.
- The round trip is timed on the sleep-inclusive clock (D5) as well, and the sample is discarded when
  that reading exceeds the steady one by more than 100 ms. `steady_clock` stops during sleep on Linux
  (on macOS libc++'s `steady_clock` is `CLOCK_MONOTONIC_RAW`, which counts sleep, so there the steady
  round trip already includes it and the sample is dropped by the 2 s cap or carries the sleep in its
  uncertainty), so a call that spanned a sleep would otherwise show a short round trip while the
  responder's time moved on by the sleep, giving an offset wrong by the sleep's length with a small
  uncertainty. The jump detector cannot see that case, because both of its clocks include the sleep.
- A rolling window of 8 usable samples; the estimate is the sample with the shortest round trip
  (ties go to the newer one), the filter NTP uses because it is least affected by asymmetric delay.
- A sample is unusable when the call failed, `server_time` is absent or not positive, the round trip
  is negative or over 2,000 ms, or the arithmetic would overflow. A sample past the age limit below
  is dropped.
- The window lives with the heartbeat thread's connection and starts empty on reconnect, because the
  new responder may be a different machine.
- The sample age limit is 10 minutes or two heartbeat intervals, whichever is longer: the tags are
  built before each beat's call, so the newest sample is about one interval old when reported, and a
  fixed 10 minutes would leave an agent with a long `--heartbeat` never reporting. A non-positive
  interval gets the 10 minutes, and one too large to double gets no limit.
- **Limit:** after a gradual correction (a slew, which on Linux and macOS moves the sleep-inclusive
  clock too and so cannot be detected), the reported offset can trail the correction until a newer
  exchange is the fastest or the old one ages out. The uncertainty describes each exchange when it was
  taken. NTP handles this by growing each sample's error bound with its age; that is not done here,
  because a time service's maximum slew rate (chrony up to 8.3%) would make every bound uselessly wide.
  The user manual states the limit.

A per-beat window was chosen over an on-demand burst of several exchanges. A burst gives a better
single estimate but costs traffic and needs a trigger; it is planned as `clock.check` (D12).

### D5. Jump detection: detect, flush, report

The agent compares how far its wall clock moved with how far a **sleep-inclusive** monotonic clock
moved, at three points per heartbeat: the tag build, just before the RPC and just after it. A
difference above 100 ms (on Windows, plus 100 ppm of the monotonic time between the two readings) is
a step: the
window is flushed (its samples describe the old clock), and a step seen just after the RPC also drops
that exchange's sample. Checking around the call, not only once per beat, catches two opposite steps
on either side of a call (VM guest tools and a time daemon fighting over the clock), which cancel over
a whole interval and would otherwise leave a sample of a different clock in the window. The 100 ppm
allowance exists only on Windows (`kSuspendInclusiveClockDrifts`), where `GetTickCount64` runs at the uncorrected hardware rate while the
time service corrects the wall clock: without it a long heartbeat interval would flush on every beat
and never report. Its cost is that on Windows a step smaller than the allowance goes unseen over a
long interval (460 ms in total at a one-hour interval), and the old offset can then be reported until
newer exchanges replace it; at the default 30 s interval the limit is 103 ms. Linux and macOS get no
allowance, because there the time service slews both clocks together (measured on macOS:
under an active kernel frequency correction of -2.7 ppm, `CLOCK_MONOTONIC` tracked `CLOCK_REALTIME`
to 0.000 ppm while the uncorrected `CLOCK_MONOTONIC_RAW` drifted -2.74 ppm), and an allowance would hide real steps: a draft
that applied it everywhere reported a 450 ms step as the old offset for two hours at a one-hour
interval (governance, 2026-12-08). 100 ppm is a typical crystal error, not the worst: on Windows
hardware drifting faster, a long interval flushes the window every beat, so the offset stays absent
(never wrong) for as long as that drift lasts, and at about two hours or more such drift can also be
counted as jumps. Above 1,000 ms a step is also a jump: counted, with its signed size
recorded. Because there are three check points per beat, `yuzu.clock_jumps` can rise by more than one
in a beat (two opposite steps around a call count twice), and `yuzu.clock_last_jump_ms` keeps only
the latest; PR 2 and PR 3 must read the count's increase, never assume one jump per beat. A
leap second inserted by a host that does not smear it is a real step of about 1 s: it flushes the
window, and whether it counts as a jump depends on rounding at the strict 1,000 ms threshold; PR 3's
alerting should expect it. The 100 ms flush threshold catches the steps NTP daemons make (ntpd steps corrections above
128 ms); a first draft flushed only above 1,000 ms, and a 900 ms step was then reported as the old
offset for minutes (governance, 2026-12-08).

The monotonic clock must keep counting through suspend, or waking a laptop would read as a forward
jump. Per OS, each confirmed against the platform documentation:

| OS | Clock | Why |
|---|---|---|
| Linux | `CLOCK_BOOTTIME` | `CLOCK_MONOTONIC` stops during suspend on Linux (clock_gettime(2)). |
| macOS | `CLOCK_MONOTONIC` | Continues to increment while the system is asleep (clock_gettime(3)). |
| Windows | `GetTickCount64` | Microsoft's Interrupt Time guidance names it for elapsed time that accounts for sleep or hibernation. |

An unsupported platform reports no jumps and no offset rather than a wrong one.

On Linux and macOS a time service's gradual correction (slewing) adjusts the sleep-inclusive clock as
well, so it cancels out. On Windows `GetTickCount64` is not adjusted, so a slew accumulates in the wall
clock only: it flushes the window above the step limit (a slew rate above about 0.34% at the default
30 s interval) and counts as a jump above 1 s. The Windows Time service's slew rate depends on its
configuration (`PhaseCorrectRate`, `MaxAllowedPhaseOffset`) and is not bounded here, so a large w32time
correction can flush the window or count as a jump even at the default interval, and more readily with
a long `--heartbeat`. That reports a real correction rather than a wrong offset, but PR 3 must weigh it
before alerting on `yuzu.clock_jumps`.

The detector lives with one connection, like the window, so a step while the agent is disconnected
or reconnecting is not counted. The offset is still right: the new window starts empty.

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

The label is derived by the server, never taken from the agent: a direct heartbeat arrives on the
server's own path, and a relayed one carries `BatchHeartbeatRequest.gateway_node`. Because the window
resets per connection and a session's heartbeats go through the gateway holding it, every estimate
describes the node that relays it. PR 1 therefore needs no responder tag. Under ADR-0073's opaque
relay the gateway must not add one either. One exception PR 2 must handle: agents connected directly
to a server pool behind a per-request load balancer may be answered by different replicas within one
connection, so their window mixes replica clocks and the per-request label does not describe the
estimate.

### D11. On by default, with an off switch

`--clock-offset-disable` (`YUZU_AGENT_CLOCK_OFFSET_DISABLE`) stops both the measurement and the tags.
The cost is a few arithmetic operations and four short tags per beat.

The data is machine health, attributable to a device but not usage-class: it describes the
endpoint's clock, not what anyone does on it, and the jump count records changes to the clock, not
user activity. It is default-on for that reason, with the flag as the deployment-level opt-out in the
same shape as `--dex-disable` and `--inventory-disable`. It is not evidence of log or audit timestamp
integrity: audit timestamps are server-authored (D14).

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
| `yuzu.clock_jumps` | Jumps since agent start (can rise by more than one per beat, D5) | At least one jump |
| `yuzu.clock_last_jump_ms` | Signed size of the latest jump, ms | With the count |

**Absent, not zero:** no usable sample means no offset tag. `0` always means "measured as in step".
An absent offset does not say why (disabled, unsupported platform, older agent, or no sample yet); a
later additive tag can say so if PR 2 needs it. The jump count survives reconnects (it describes the
endpoint, not the connection) but restarts with the agent, so a reader must treat a decrease as a
counter reset.

### D14. Never a security input

The value is self-reported by the agent. It must never feed authorization, certificate validation,
audit timestamps or any other trust decision. Server-authored time (for example the DB-clock authority
in the session store) is unaffected.

## Interaction with ADR-0073

ADR-0073 (Proposed) sends state tags as deltas and retires `yuzu.uptime_s` because it "changes every
beat by construction". `yuzu.clock_offset_ms` and `yuzu.clock_uncert_ms` also change by a few
milliseconds on almost every beat, so as state tags they would be re-sent every beat fleet-wide.
`yuzu.clock_jumps` and `yuzu.clock_last_jump_ms` change only on a jump and are ordinary state tags.
ADR-0073 D1 requires every key the agent core can emit to be listed in its class table, so all four
must be listed, not only the two volatile ones.

**Ruling (2026-12-08): ship as-is.** Today every tag is sent whole on every beat, so nothing changes in
cost now. When ADR-0073 is implemented, its tag-class table **must classify the two volatile clock
tags**, choosing one of:

- a **deadband**: the agent holds the reported pair until the offset moves by a set amount (for
  example 100 ms) or the uncertainty halves or doubles, which keeps them state tags that rarely change;
- the **interval class**, alongside `yuzu.perf_*` and `yuzu.net_*`, sent whole every beat. This
  stretches that class, which is defined as measured over one beat's interval; the offset is a
  windowed estimate, so the deadband is the better fit.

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
- Asymmetric network delay, and the responder's own processing time between receiving the call and
  stamping its time (the server stamps after ingesting the heartbeat), bias the estimate by up to the
  reported uncertainty. The minimum-round-trip filter limits this; it cannot remove it. PR 2 may move
  the server's stamp to the start of the handler.

## Delivery

Tracked in #9999. PR 1 is #10003. Follow-ups from its governance run: #10000, #10001, #10002.

| PR | Scope |
|---|---|
| 1 (this) | Agent: estimator, jump detection, the four tags, the off switch, unit tests, user manual. |
| 2 | Server: bands, latest value, band-change events, responder label and suspect-gateway pattern, device page, REST + MCP under `Infrastructure:Read`. Move the four tag-name constants to a pure shared header under `common/include/` so agent and server use one copy. |
| 3 | Prometheus fleet figures, an alert rule, a DEX jump observation. |
| later | D12 items. |

## Routed concerns

No routed-concern row names these files. The change is C++ in the agent core (`cpp-expert`,
`cpp-safety`), per-OS (`cross-platform`, and `docs/os-capability-matrix.md` for the per-OS clock), and
user-facing (`docs-writer`). PR 2 adds a REST route and MCP tool and so routes to the agentic-first and
access-control rows; PR 3 routes to the observability row.
