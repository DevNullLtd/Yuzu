# #7051: an H7 control for the server's management address

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (the H7 control in its follow-up list); it does not
close it, and it does not close slice 13.7 (#7062). The rig is the single-replica WS-13 13.0 failover spike, one
host, a handful of runs per arm, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]**
(read from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences
are method or caveats.

## The question

The 13.0 record (`ws13-0-gateway-failover.md`, hypothesis H7 and finding 5) reports that with the server's
`--gateway-command-addr` pointing at `gateway-1:50063` alone, killing gateway-1 left every dispatch probe
undelivered, to agents on surviving nodes as well as to agents on the dead one, while with the management plane
behind the VIP every probe to an agent on a surviving node was delivered. Those two groups of runs differ in
more than the management address (the run dates, the zone order, the host load), so the 13.0 record lists "an
H7 control that proves the management address was the only difference" as a follow-up (item 4). This record is
that control. It answers one question: **with the other settings held the same, does changing only the server's
management address change whether a command reaches an agent on a surviving gateway after a gateway is killed?**

## Setting

- **Rig [measured].** The 100-agent rig used by the F2, F3 and refusal-control records, image tag
  `s6-57f31114f8`, harness `scripts/ha/ha-gateway-failover-spike.sh` (`script_sha` `fdfa178ce268`, the same
  script as the repository's, unchanged). Server, Postgres, three clustered gateways, an HAProxy L4 VIP, CoreDNS
  and 100 real agents over TLS, on one host. Agents address the gateways by DNS (`gw-dns.ha.test`, three static
  A records).
- **The fault is the same in every run [measured].** `F1`: `docker kill` of one gateway, then a 150 s window,
  with dispatch probes (one `os_info` command to one agent each) **sent** at about +10 s, +16 s and +120 s after the
  fault; the harness labels them "+10 s" (two probes) and "+120 s". The dispatch CSV's timestamp is when the
  harness **read** each result, 6 s after sending it, so in the eight runs with a victim-attached probe it shows +16.2
  to 16.3 s, +22.3 to 22.4 s and +126.5 s (the two fixed-order arm C runs have no such probe: their first
  other-node probe was sent at about +10 s and read at +16.3 s); the server log's first dispatch line of
  `113312` is at +10.3 s.
  Each run began with the harness's settle step, which restarts the 100 agents so every run starts from a
  freshly spread fleet.
- **How a probe's agent is chosen [code, `ha-gateway-failover-spike.sh` probe loop; measured].** The
  victim-attached probe goes to the first agent whose route row names the victim, and the other-node probe to
  the first agent whose route row names any other node, **read from the route table at probe time**, with no
  ordering. So "other-node" means "routed to another gateway at that moment", which in the fixed-order arm A and B runs is
  [inferred] necessarily an agent that had re-attached from the victim (in the fixed-order arm C runs nothing had
  moved). The two other-node probes of a run (sent at about +16 s and +120 s) went to the **same agent in nine of the
  ten runs** (not `123050`, arm B, where they went to two different agents), and in `123050` and `123951` the
  victim-attached probe and the first other-node probe also named one agent (it had re-attached in the 6 s
  between). So the six arm A probes are **three agents probed twice each**, arm B's six probes are **four
  agents**, and arm C's four counted probes are **two agents**: not independent samples. The dispatch CSV does not record which gateway the chosen agent was on.
- **What varies [measured].** (a) The management address, set with the harness's `mgmt` command, which recreates
  the server: `node1` is `gateway-1:50063` alone, `vip` is `gw-mgmt.ha.test:50063` behind HAProxy. (b) The victim,
  forced with `--victim`.
- **Three arms.** A: management address `node1`, victim gateway-1 (the H7 case). B: management address `vip`,
  victim gateway-1 (the control: designed to change only the address from A). C: management address `node1`, victim
  gateway-2 (a second control: the address is the same as A, the victim differs, and gateway-1 stays up).
- **Two zone orders, and only one of them is comparable to the 13.0 H7 runs, in zone order only [measured].** The first batch
  (six runs) ran with the rig's **fixed-order** DNS zone, where every agent resolves the first record, so all
  100 agents were on gateway-1 before every fault. That is not the spread the 13.0 H7 runs had (the 13.0 record
  says every DNS run used the shuffled zone). Arm C in that batch therefore killed a node holding **no** agents
  and says nothing about the question; those two runs are listed below and are not counted as evidence for arm
  C. The rig was then switched to the **shuffled** zone (the DNS container recreated) and four more runs were
  made. The shuffled runs are the comparable ones **in zone order only**, one in each of arms A and B and two in arm C
  (the 13.0 H7 kill runs used 300 agents, with 107 and 108 on the victim, and these use 100); the fixed-order A and
  B runs are a second pair under a different distribution.
- **Run order and spread [measured].** Run order was not randomised and the arms were not interleaved evenly.
  Pre-fault agents per gateway (1/2/3), the zone and the host's one-minute load at the fault:

| # | Run | Zone | Arm | Agents 1/2/3 | Load |
|---|---|---|---|---|---|
| 1 | `113312` | fixed | A | 100/0/0 | 1.03 |
| 2 | `114449` | fixed | B | 100/0/0 | 0.79 |
| 3 | `115412` | fixed | C (empty node) | 100/0/0 | 0.72 |
| 4 | `120323` | fixed | B | 100/0/0 | 0.80 |
| 5 | `121246` | fixed | A | 100/0/0 | 0.74 |
| 6 | `122113` | fixed | C (empty node) | 100/0/0 | 0.70 |
| 7 | `123050` | shuffled | B | 41/24/35 | 0.68 |
| 8 | `123951` | shuffled | C | 44/27/29 | 0.89 |
| 9 | `124828` | shuffled | A | 26/39/35 | 0.64 |
| 10 | `125712` | shuffled | C | 32/43/25 | 1.27 |

- **The rig was repaired once between runs [measured].** The gateways' bind-mounted `sys.config`, the HAProxy
  configuration and the CoreDNS configuration pointed into worktrees that were removed after run 1, so gateway-1
  could not restart for the next attempt (that attempt aborted at its settle step and measured nothing; its
  driver log is archived). The three gateways and HAProxy were recreated from the repository's stock
  `reference-gateway-sys.config` and `haproxy.cfg` at the same image tag, with no edit (CoreDNS was recreated
  later, at the switch to the shuffled zone). **Run 1 (`113312`, arm A) is the only run taken before the repair**,
  on the original containers; the other nine ran on the recreated ones. Leaving run 1 out leaves arm A with two
  runs and four probes, and the result is the same.

## Result

Probes to an agent routed to a gateway other than the victim at probe time ("other-node") are the ones that bear on
H7. Each arm's probes are few and not independent (see above): read the counts as a direction, not a rate.

| Arm | Zone | Runs | Distinct agents probed | Other-node probes delivered |
|---|---|---|---|---|
| A, address `node1`, kill gateway-1 | fixed, fixed, shuffled | 3 | 3 | **0 of 6** |
| B, address `vip`, kill gateway-1 | fixed, fixed, shuffled | 3 | 4 | **6 of 6** |
| C, address `node1`, kill gateway-2, agents on gateway-2 | shuffled, shuffled | 2 | 2 | **4 of 4** |
| C, address `node1`, kill gateway-2, **no** agents on it | fixed, fixed | 2 | 2 | 4 of 4 (not counted: empty node) |

- **[measured]** In arm A, none of six other-node probes was delivered. Four came back as status 2 with
  `[gateway_unavailable] Gateway unreachable`; two (the second probe of `113312` and of `124828`, read at +22.4 s and +22.3 s) had **no response
  recorded when the harness read them**; the server log shows the same three attempts ending at about the read time
  (`113312`) or about 4 s after it (`124828`). In arm B, all six were delivered with status 1. In arm C, all four were delivered. At the
  later probe, arm A is 3 of 3 explicit failures and arm B 3 of 3 delivered.
- **[measured]** Re-registration after the kill was the same shape in every run that moved agents, whichever
  address was set: p50 8.95 to 9.93 s, max 12.7 to 13.2 s (arm A, shuffled: 26 agents; arm B, shuffled: 41; arm C,
  shuffled: 27 and 43). The management address did not change how fast agents re-attached; it changed whether a
  command could reach them.
- **[measured]** The victim-attached probe was not recorded as delivered at the harness's read in any arm (every
  run that had one: arm A 3 of 3, arm B 3 of 3, arm C 2 of 2). In `114449` (arm B) the server log shows that command
  completing with status 1 about 1 s **after** the read, after one UNAVAILABLE attempt through the VIP. In four other
  runs it was recorded as status 2 with no error text, which this record does not explain. **[inferred]** It is sent at about +10 s, when the victim's agents had not finished
  re-registering (lost-connection p50 about 7.5 s, re-registration p50 about 9 to 10 s and max about 13 s), so a route
  row still naming the victim at that moment is expected; in two runs the same agent was reached 6 s later as an
  other-node probe, after it had re-attached. The probe is not recorded as delivered in all three arms, including the VIP
  arm where the management address is not at issue, so it carries no weight for H7. No run had a victim-attached probe at the
  later time, because by then no route row named the dead node.
- **[code] and [measured]** The mechanism is the one the 13.0 record names. The server's command forwarder
  (`forward_worker`, `server/core/src/server.cpp`) retries a `SendCommand` three times, only on `UNAVAILABLE`,
  against the single stub it resolved, then answers `gateway_unavailable` ("Gateway unreachable after 3
  attempts"; the "failed after 3 attempts" log line); in single-cluster mode the stub pool always resolves to
  the one `gateway_command_address` stub, with no fallback to another address
  (`server/core/src/gateway_mgmt_stub_pool.hpp`, header comment). The server logs of both arm A runs read for this
  record (`113312`, `124828`) show those three attempts for each probe against the killed gateway's management
  port. Of the three arm B runs, `120323` and `123050` show no UNAVAILABLE attempt, and `114449` shows one, about 15 s
  after the kill (a victim-attached probe through the VIP, `Handshake read failed`, rescued by the retry about 2 s
  later), so the VIP arm is not free of forwarding failures after a kill. The dial error differs between runs and
  is not explained here: `113312` and `121246` (fixed zone) fail to resolve `gateway-1`, `124828` (shuffled zone)
  fails to connect to `10.77.12.11:50063`; the zone and a warm channel (`124828` is the one arm A run with no
  server recreate just before it) are both candidates, and the name-resolution failure may be Docker's DNS
  dropping the killed container's name, which was not tested.
  Arm C delivered with the same address when the killed node was not the one it names.

## What this does and does not show

- **It shows, on this rig, that the result is consistent with the management address being what decides
  whether dispatch to agents on surviving gateways works after a kill.** Arms A and B are consistent in all three pairs,
  in two distributions; arm C shows the single address is not at fault when the node it names survives. It does
  **not** show that nothing else differed: the arms were not randomised or interleaved, a server recreate
  preceded most A and B runs, the host's load ranged from 0.64 to 1.27 and the dial failure differed between runs, and
  run 1 predates the repair.
- **It does not say a VIP is the answer.** The VIP here is one HAProxy container, itself a single point of
  failure, and the harness never faulted it, so nothing here says a dead VIP is survivable and nothing here is
  evidence that the VIP arm is a validated or supported management plane. Slice 13.7 (#7062) and the recorded "one
  name in front of every gateway node" decision are untouched by this record. The operator guidance for the
  management address is the "Management address" paragraph of `docs/user-manual/gateway.md`; this record does
  not change it.
- **What an operator would see.** [code, `docs/prometheus/yuzu-alerts.yml`] `YuzuGatewayForwardUnavailable` alerts on
  `yuzu_server_gateway_forward_total{status="unavailable"}` rising, and it can only move after a command has been
  tried and failed (measured from the server log: about 6 s with a name-resolution failure, `113312`, and about 16 s with a connect timeout, `124828`, plus its `for: 2m`). It was
  **not** exercised here: the rig has no Prometheus. Nothing probes the management address before a command is
  sent, so "the address names a dead node" is not distinguishable beforehand from "one gateway is dead".
- **It does not say how long dispatch stays broken in arm A.** The window ended at 150 s, with the last probe
  at about +126 s; whether the server recovers later, or on a gateway restart, was not measured.
- **Small numbers.** Three runs in each of arms A and B and two counted in arm C; the A and B runs split across two
  zone orders, so one shuffled-zone run in each of arms A and B. A probe is one command to one agent, and the
  probes of a run share an agent.
- **Single replica, one host, no second server.** Nothing here is evidence for the two-replica question
  (#7082).
- **Not done here:** the lost-command repeat (13.0 finding 10, follow-up item 6; since advanced in
  `ws13-0-f10-lost-command-repeat.md`), the early-harness reruns on the corrected clock (item 5). H9 (a command in
  flight at fault time) has since been run twice, and the lost-command repeat once more, interleaved, in
  `ws13-0-f3-probes-f10-interleave-h9.md`; the rest remains open on #7051.

## State left

The rig is up with the management address on the VIP and the shuffled zone selected. The last run killed gateway-2;
it was restarted afterwards and holds no agents (agents do not rebalance), with gateways 1 and 3 holding 51 and 49 at
the check. These are point-in-time statements, not lasting ones. The run directories are under `~/.local/share/yuzu/ws13-spike/current/`
(never the repository): the ten runs are `run-F1-dns-113312`, `-114449`, `-115412`, `-120323`, `-121246`, `-122113`
(fixed zone) and `-123050`, `-123951`, `-124828`, `-125712` (shuffled zone). A same-machine copy with checksums, the
final invocation's driver script (the earlier two invocations' scripts were not kept; their logs are) and all
three driver logs, **unscrubbed and not off-host**, is described in `ws13-0-run-data-archive.md`.
