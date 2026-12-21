# #7051: a positive control for the gateway's "the gateway is busy" refusal

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (the refusal positive control in its follow-up
list); it does not close it. The rig is the single-replica WS-13 13.0 failover spike, one host, **one run**, and
a result here is evidence for this rig only. It is **not a capacity result**: the limits were set to their
minimum to force a refusal, so nothing here says at what load a gateway at its default limits refuses a
registration, and it is not evidence for the two-replica question (#7082).

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]**
(read from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences
are method or caveats.

## The question

The 13.0 record (`ws13-0-gateway-failover.md`, finding 9) reports that no agent log in 45 kill runs contains
the gateway's "the gateway is busy" refusal, and the F2 and F3 records (`ws13-0-f2-long-window-100-agents.md`,
`ws13-0-f3-dropped-upstream-100-agents.md`) found none either. An absence of a log line is only evidence if
the line can appear. #7051 asks for a positive control: lower the gateway's register queue limit
(`upstream_register_queue_max`) until the refusal is produced and appears in an agent log, then repeat a kill.
This record is that control. It answers one question: **when a gateway refuses a registration, does the
refusal reach the agent's log, in a form a search for "the gateway is busy" finds?**

## Setting

- **Rig [measured].** The same 100-agent rig as the F2 and F3 records: server, Postgres, three clustered
  gateways, an HAProxy L4 VIP, CoreDNS and 100 real agents over TLS, on one host, image tag `s6-57f31114f8`.
  The agents were the ones left running with DEX, inventory and Spark enabled after the F3 run, and the rig had
  been up for about 28 hours with no fault active [measured, `docker ps`]. At the start gateway-1 held 50
  agents, gateway-2 held 50 and gateway-3 held none.
- **Limits lowered on one gateway [measured].** Gateway-3 was recreated with a scratch copy of
  `deploy/docker/reference-gateway-sys.config` that adds `{upstream_register_concurrency, 1}` and
  `{upstream_register_queue_max, 0}`. The repository file was not edited, and the scratch copy is archived (see
  `ws13-0-run-data-archive.md`). The gateway's `yuzu_gw_upstream_permit_limit{class="register"}` read 1
  afterwards (the default is 48, with a wait queue of 10,000 [code,
  `yuzu_gw_upstream_regulator.erl:154-156,315-326`]). With one permit and no queue, a `Register` that finds no
  free permit is refused at once as `overloaded` [code, `yuzu_gw_upstream_regulator.erl:359-367`; the register
  limit is shared with replay holders, so a held replay permit also counts as held, and an already-expired
  caller is counted as `deadline` first]. Gateways 1 and 2 kept their default limits.
- **Fault [measured].** One kill: `docker kill` of gateway-1 at 2026-12-16T00:11:31Z, with a 1 Hz sampler on
  gateways 2 and 3 started about 5 s earlier and run for 150 s after the kill. No iptables fault, no churn, no
  dispatch probes.
- **What the refusal looks like [code].** `retryable_error(overloaded)` answers `UNAVAILABLE` with the text
  "Registration not forwarded: the gateway is busy; retry" (`yuzu_gw_agent_service.erl:589`), and the regulator
  counts it in `yuzu_gw_upstream_permit_refused_total{class="register",reason="queue_full"}`.

## Result

- **Gateway-3 refused 54 registrations [measured].** Its `queue_full` counter for the register class rose from
  0 to 54 (first seen about 9 s after the kill, flat from about 50 s after it, sampled about once a second);
  its `deadline` counter stayed 0. Gateway-2's counters stayed 0 throughout.
- **The refusal reached the agent logs [measured].** The 100 agents' container logs since the start of the run
  contain **54 lines** reading "Failed to register with server: Registration not forwarded: the gateway is busy;
  retry" (`[error]` level), spread over **20 agents**. The count equals the gateway's counter in this run; that
  is an observation, not a guarantee that every counted refusal is logged by an agent (the gateway's own
  re-presentation of a session takes a register permit too and has no agent log line [code,
  `yuzu_gw_upstream.erl:1038-1044`], and an agent that gives up before the reply would be counted and not
  logged; the equal counts are consistent with neither having occurred, though not proof of it). The
  first such line is stamped 00:11:40 and the last 00:12:19 (agent container clock, UTC; it agrees with the
  sampler's first sighting within a second). Of the 20 agents, 9 were refused once, 2 twice, 3
  three times, 3 four times and one each five, seven and eight times.
- **Every refused agent registered afterwards [measured].** Each of the 20 logs a "Registered with server" line
  after its last refusal. All 50 of gateway-1's agents logged "Connection lost" and then registered, and the
  sampler shows gateway-3 holding 50 agents and gateway-2 still 50 (100 attached) about 60 s after the kill
  (about 1 s sampling). Under HAProxy's `leastconn`, gateway-2 was already at 50, so all 50 of gateway-1's
  agents went to gateway-3, the node with the lowered limits [inferred from the final counts].
- **So a search for "the gateway is busy" in agent logs detects this one refusal, `overloaded` on the register
  class [measured, one run].** The gateway counter and the agent logs agree one for one. **The counter is the
  authoritative signal and the agent log a cross-check**: container logs rotate and agents restart, and the
  counter is per gateway and per reason.

## What this does and does not establish

- It establishes the detector for **one** refusal reason. The gateway answers four other retryable refusals with
  other texts (`yuzu_gw_agent_service.erl:577-595`): "the server is unreachable" (circuit open), "could not reach
  the server in time" (deadline), "the gateway is stopping" and "the gateway's upstream client is restarting".
  A search for "the gateway is busy" cannot see any of them, and during a gateway kill several are at least as
  plausible. The control exercised only `overloaded`. Its `deadline` and `stopping` counters (register class) read 0 on
  both sampled gateways; the circuit-open and upstream-restarting refusals were not recorded.
- So the absence of "the gateway is busy" in the earlier records means that, **if those agent logs are complete**,
  no gateway refused a registration as `overloaded` in a fleet of that size. It does not show the permit counters
  stayed at zero (they were not sampled there, so that is [inferred]), it says nothing about the other four
  reasons, and the control did not test whether those earlier logs are complete. The refusal text has been in the gateway
  since commit `8b9f4c7255` (2026-10-17) [code], before the 13.0 spike; the image tag of each earlier run was not
  checked against it.
- It does not say how close a default-limit gateway comes to refusing. At 48 permits and a 10,000-entry queue,
  gateway-3 would not have refused any of these 50 registrations [inferred from the limits; not run], and the
  13.0 record's argument that a few hundred agents cannot fill that queue is unchanged by this run.
- The time to attach (about 60 s for 50 agents on one node) is a property of a one-permit, no-queue gateway
  under a deliberately forced burst. **Do not compare it with the 13.0 recovery times or quote it as a recovery
  time.**
- The refused agents chose their own reconnect delays (agent 14's first five were 3 s, 1 s, 2 s, 1 s and 1 s), and
  the gaps between refusals in the two longest logs ranged from 1 s to 15 s [measured]. That is the agent's
  backoff, not a gateway property, and two logs are not a survey of it.
- Agents also logged "failed to connect to all addresses" through the VIP before it ejected the killed gateway
  (25 of the 50 agents that had been on gateway-1). That is the F2/F3 health-check topic and is not analysed here.
- One host, one run, one kill, and a sampler at about 1 s.

## For an operator, and the rig's state afterwards

- No shipped alert fires on register refusals. `docs/prometheus/yuzu-alerts.yml` mentions
  `yuzu_gw_upstream_permit_refused_total{class="register"}` only in the description of `YuzuGatewayUpstreamSlow`,
  which fires on `yuzu_gw_upstream_slow == 1`; no rule expression uses the counter [code].
  Whether that alert would have fired in a no-queue burst like this one was not checked, and no rule change is
  proposed here.
- After the run gateway-1 was started again and gateway-3 was recreated from the repository's unmodified
  `reference-gateway-sys.config`; all three gateways then reported ready with `permit_limit{class="register"}` 48,
  and 49, 50 and 1 agents were attached to gateways 1, 2 and 3 at that moment (gateway-3's 50 agents had
  reattached elsewhere when it was recreated) [measured]. The rig is up with no
  fault active, and the agents still have DEX, inventory and Spark enabled.

## Raw data

The sampler file (`permits.csv`), the scenario script (`kill1.sh`), its log, the scratch `sys.config` and the
compose override, and the 100 agents' logs since the run start are on the machine that ran the rig. They are
copied into the archive described in `ws13-0-run-data-archive.md`, which says what that archive is and is not.
SHA-256 prefixes of the files in it:

| File | Prefix |
|---|---|
| `permits.csv` | `7fde2a952fdbb268` |
| `kill1.sh` | `c141a926acb416ba` |
| `kill1.log` | `e8c8ca2f16cfdc94` |
| `gw3-sys.config` | `5e05b6b3f2b76a88` |
| `gw3-override.yml` | `0d52d6171c4fda8b` |
| `t0` (scenario start time) | `6cd03a4d219571fa` |
| `agentlogs-since-t0.tar.gz` | `1e26d64af321681f` |

A 16-character prefix detects an accidental swap and is not a tamper-evident chain.
