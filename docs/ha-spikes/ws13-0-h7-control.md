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
that control. It answers one question: **with everything else held the same, does changing only the server's
management address change whether a command reaches an agent on a surviving gateway after a gateway is killed?**

## Setting

- **Rig [measured].** The 100-agent rig used by the F2, F3 and refusal-control records, image tag
  `s6-57f31114f8`, harness `scripts/ha/ha-gateway-failover-spike.sh` (`script_sha` `fdfa178ce268`, the same
  script as the repository's, unchanged). Server, Postgres, three clustered gateways, an HAProxy L4 VIP, CoreDNS
  and 100 real agents over TLS, on one host. Agents address the gateways by DNS (`gw-dns.ha.test`, three static
  A records).
- **The fault is the same in every run [measured].** `F1`: `docker kill` of one gateway, then a 150 s window,
  with dispatch probes (one `os_info` command to one agent each) at +10 s and +120 s. Each run began with the
  harness's settle step, which restarts the 100 agents so every run starts from a freshly spread fleet.
- **What varies [measured].** (a) The management address, set with the harness's `mgmt` command, which recreates
  the server: `node1` is `gateway-1:50063` alone, `vip` is `gw-mgmt.ha.test:50063` behind HAProxy. (b) The victim,
  forced with `--victim`.
- **Three arms.** A: management address `node1`, victim gateway-1 (the H7 case). B: management address `vip`,
  victim gateway-1 (the control: only the address differs from A). C: management address `node1`, victim
  gateway-2 (a second control: the address is the same as A, the victim differs, and gateway-1 stays up).
- **Two zone orders, and only one of them is comparable to the 13.0 H7 runs [measured].** The first batch
  (six runs) ran with the rig's **fixed-order** DNS zone, where every agent resolves the first record, so all
  100 agents were on gateway-1 before every fault. That is not the spread the 13.0 H7 runs had (the 13.0 record
  says every DNS run used the shuffled zone). Arm C in that batch therefore killed a node holding **no** agents
  and says nothing about the question; those two runs are listed below and are not counted as evidence for arm
  C. The rig was then switched to the **shuffled** zone (the DNS container recreated; the pre-fault spread across
  gateways 1, 2 and 3 was 41/24/35 for arm B, 44/27/29 and 32/43/25 for the two arm C runs, and 26/39/35 for arm A) and four more runs were made: one in arm
  B, two in arm C and one in arm A. The shuffled runs are the comparable ones; the fixed-order A and B runs are a
  second, independent pair under a different distribution.
- **The rig was repaired once between runs [measured].** After the first run, the gateways' bind-mounted
  `sys.config` and the HAProxy and CoreDNS configuration files pointed into worktrees that had been removed, so
  gateway-1 could not restart for run 2 (the run aborted at its settle step and measured nothing). The three
  gateways and HAProxy were recreated from the repository's stock `reference-gateway-sys.config` and
  `haproxy.cfg` at the same image tag, with no edit. No run in this record was taken on a half-repaired rig.

## Result

Probes to an agent on a gateway other than the victim ("other-node") are the ones that bear on H7.

| Arm | Zone | Runs | Other-node probes delivered |
|---|---|---|---|
| A, address `node1`, kill gateway-1 | fixed, fixed, shuffled | 3 | **0 of 6** |
| B, address `vip`, kill gateway-1 | fixed, fixed, shuffled | 3 | **6 of 6** |
| C, address `node1`, kill gateway-2, agents on gateway-2 | shuffled, shuffled | 2 | **4 of 4** |
| C, address `node1`, kill gateway-2, **no** agents on it | fixed, fixed | 2 | 4 of 4 (not counted: empty node) |

- **[measured]** In arm A, none of six other-node probes was delivered. Where an answer came back it was status
  2 with `[gateway_unavailable] Gateway unreachable`; the +10 s probes in some runs had no response at all.
  In arm B, all six were delivered with status 1 and output. In arm C, all four were delivered.
- **[measured]** Re-registration after the kill was the same shape in every run that moved agents, whichever
  address was set: p50 about 9 to 10 s, max about 13 s (arm A, shuffled: 26 agents; arm B, shuffled: 41; arm C,
  shuffled: 27 and 43). The management address did not change how fast agents re-attached; it changed whether a
  command could reach them.
- **[measured]** The +10 s probe to an agent still routed to the **victim** was not delivered in any arm
  (every run that had one: arm A 3 of 3, arm B 3 of 3, arm C 2 of 2). At +10 s the victim's agents had not
  finished reconnecting (lost-connection p50 about 7.5 s, re-registration p50 about 9 to 10 s), so this probe
  says nothing about the management address. No run had a +120 s victim-attached probe, because by then no
  agent was still routed to the dead node.
- **[inferred]** The mechanism is the one the 13.0 record names: the server dials one management address, and
  when that address is the node that was killed there is no path to any gateway, so a command to an agent on a
  live gateway fails; arm C is consistent with this, since the same address with a different node killed
  delivered. This was read from the arms, not traced in server logs for this record.

## What this does and does not show

- **It shows, on this rig, that the management address alone decides whether dispatch to agents on surviving
  gateways works after a kill.** Arms A and B differ in nothing else, in two independent distributions, and
  arm C shows the single address is not at fault when the node it names survives.
- **It does not say a VIP is the answer.** The VIP here is one HAProxy container, itself a single point of
  failure, and the harness never faulted it. Slice 13.7 (#7062) and the recorded "one name in front of every
  gateway node" decision are untouched by this record, and nothing here says which management shape a
  deployment should use.
- **It does not say how long dispatch stays broken in arm A.** The window ended at 150 s, with the last probe
  at +120 s; whether the server recovers later, or on a gateway restart, was not measured.
- **Small numbers.** Three runs in each of arms A and B, two in arm C; the six A and B runs split across two
  zone orders. A probe is one command to one agent. This is a control, not a rate.
- **Single replica, one host, no second server.** Nothing here is evidence for the two-replica question
  (#7082).
- **Not done here:** the lost-command repeat (13.0 finding 10, follow-up item 6), the early-harness reruns on the
  corrected clock (item 5), and H9 (a command in flight at fault time). They remain open on #7051.

## State left

The rig is up with the management address back on the VIP, the shuffled zone selected, and no fault active.
The run directories are under `~/.local/share/yuzu/ws13-spike/current/` (never the repository): the ten runs are
`run-F1-dns-113312`, `-114449`, `-115412`, `-120323`, `-121246`, `-122113` (fixed zone) and `-123050`,
`-123951`, `-124828`, `-125712` (shuffled zone). The archive is described in `ws13-0-run-data-archive.md`.
