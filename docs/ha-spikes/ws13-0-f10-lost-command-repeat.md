# #7051: a repeat of 13.0 finding 10, with the management node as the variable

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (follow-up item 6, the repeat of finding 10); it
does not close it, and it does not close slice 13.7 (#7062). The rig is the single-replica WS-13 13.0 failover
spike, one host, 100 agents, a handful of runs per condition, and a result here is evidence for this rig only.

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]**
(read from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences are
method or caveats.

## The question

The 13.0 record (`ws13-0-gateway-failover.md`, finding 10) reports that after an agent-port silent partition (F2),
2 of 4 dispatch probes sent to agents that had **re-attached to another gateway** were accepted by the server and
never reached an agent. Its follow-up item 6 asks for the run to be repeated with the server's management address
off the victim, several times. This record answers: **after F2, does a command to an agent that has re-attached to a
surviving gateway reach it, and does the answer depend on which gateway holds the server's management
connection?**

## What went wrong first, and why it is recorded

The first batch was planned as "management behind the VIP, victims rotated", on the belief that the VIP kept the
management connection off the victim. **That was never checked, and it was false for two of its six runs.** The VIP
is an L4 `leastconn` HAProxy; the server opens its management connection lazily and holds it for days, and it sat on
gateway-2 for every run of that batch. The two runs whose victim was gateway-2 therefore had the management node as
the victim. This was found by reading HAProxy's own stats (`gw_mgmt` current sessions per backend), after the batch.

Everything below is classed by **where the management connection was**, not by where it was meant to be. From the
second batch on the harness records it in each run's `meta.txt` (`mgmt_holder=`).

## Setting

- **Rig [measured].** The 100-agent rig of the F2, F3, refusal-control and H7-control records, image tag
  `s6-57f31114f8`, three clustered gateways, an HAProxy L4 VIP, CoreDNS (shuffled zone), Postgres, one server, 100
  real agents over TLS, on one host. The server's `--gateway-command-addr` is the VIP, `gw-mgmt.ha.test:50063`.
- **The fault [measured].** `F2`, `--mode dns --window 150`: DROP of agent-edge traffic (`:50051`) on the victim.
  The management port (`:50063`) is not faulted. Probes are one `os_info` command to one agent, sent via
  `POST /api/command` and **read 6 s after sending**: at +10 s to an agent attached to the victim
  ("victim-attached"), +10 s to an agent routed elsewhere ("other-node"), and at +120 s to an other-node agent
  and to up to two **re-attached** agents.
- **Re-attached probes [code, `ha-gateway-failover-spike.sh`; measured].** The harness records the agents on the
  victim at fault time (`victim_agents.txt`) and at +120 s sends to up to two of them that now have a live route
  row on another node, **the first two in sorted agent-id order, not random**. This is the case finding 10 is
  about. The "other-node" probe goes to the first agent routed elsewhere and need not have been on the victim.
- **Run order [measured].** Not randomised. Batch c (six runs, 2026-12-18, victims gateway-1, 3, 2, 1, 3, 2):
  management on gateway-2 throughout. Batch d (six runs, victims gateway-2, 3, 2, 3, 2, 3): management moved to
  gateway-3 beforehand (gateway-2 stopped, one harmless `os_info` probe sent so the lazy connection formed
  elsewhere, gateway-2 started), HAProxy showing it on gateway-3 before and during.
- **Host load at the fault [measured].** 13.11 and 9.04 for the first two batch c runs (`122942`, `123906`;
  the host was busy after the rig repair), 0.42 to 3.91 for the rest, and 0.49 to 0.84 for batch d.

## Result

| Run | Victim | Management on | Re-attached probes delivered | Other-node delivered |
|---|---|---|---|---|
| `122942` | gateway-1 | gateway-2 | 2 of 2 | 2 of 2 |
| `123906` | gateway-3 | gateway-2 | 2 of 2 | 2 of 2 |
| `124736` | gateway-2 | **gateway-2** | **0 of 2** | 2 of 2 |
| `125630` | gateway-1 | gateway-2 | 2 of 2 | 2 of 2 |
| `130526` | gateway-3 | gateway-2 | 2 of 2 | 2 of 2 |
| `131403` | gateway-2 | **gateway-2** | **0 of 2** | 2 of 2 |
| `155830` | gateway-2 | gateway-3 | 2 of 2 | 2 of 2 |
| `160736` | gateway-3 | **gateway-3** | **0 of 2** | 2 of 2 |
| `161628` | gateway-2 | gateway-3 | 2 of 2 | 2 of 2 |
| `162539` | gateway-3 | **gateway-3** | **0 of 2** | 2 of 2 |
| `163434` | gateway-2 | gateway-3 | 2 of 2 | 2 of 2 |
| `164331` | gateway-3 | **gateway-3** | **0 of 2** | 2 of 2 |

(`dispatch.csv` also holds the +10 s victim-attached probe, undelivered at the read in every run; see below.)

| Management node vs victim | Runs | Re-attached probes delivered |
|---|---|---|
| management **off** the victim | 7 | **14 of 14** |
| management **on** the victim | 5 | **0 of 10** |

- **[measured]** All 12 runs are valid: every probe returned HTTP 200, none carries an `INVALID` file, every run
  settled with 100 agents. 24 of 24 other-node probes were delivered, including all 10 in management-on-victim runs.
  The victim held 27 to 44 agents at fault time (`victim_agents.txt`).
- **[measured]** The pattern follows the **management node**, not a gateway: gateway-2 as victim failed with
  management on gateway-2 and delivered with management on gateway-3; gateway-3 as victim delivered with management
  on gateway-2 and failed with management on gateway-3. Gateway-1 was the victim only with management elsewhere.
- **[measured]** The ten undelivered re-attached probes were accepted by the server with HTTP 200 and had no
  response recorded at the 6 s read. **Three** have a server log line "completed: status=2, exit_code=-1" (a
  failure completion: `os_info-0e7a23a64973b0b0` in `124736`, `os_info-267399862ec2365d` and
  `os_info-c6d2ddfe7fbef6c9` in `164331`); **seven have no line in the server or gateway logs** of the run
  directory (the other `124736` probe, both of `131403`, both of `160736`, both of `162539`). Command ids are
  not logged at the level the rig runs at, so **which hop dropped them is not established**, and whether any later
  completed after the read is not established (the harness reads once). So this record says "accepted and not
  delivered at the read", not "accepted then silently lost"; a status-2 completion is a reported failure, not a
  silent one.
- **[measured]** The +10 s victim-attached probe was undelivered at the read in all 12 runs (the server log shows
  a status-2 completion for it in `130526` and `161628`, and none in the other ten). It is sent before agents
  have noticed the partition, so it is expected to fail and says nothing about finding 10. The other-node probes
  were delivered even when the management node was the victim, which is **[inferred]** because they go to agents
  that need not have been on the victim.
- **[inferred, not tested]** A reading that fits: the management node has stale local state for the agents that
  were attached to it, and a command routed through it reaches the old, dead stream instead of following the
  agent's new route. No gateway-side logging was added to test this.

### Earlier runs that are not counted

- **Six runs on 2026-12-17** (`092216`, `093633`, `094619`, `100029`, `100935`, `101850`; victims gateway-1, 3, 2,
  1, 3, 2) are valid (HTTP 200) but came from the earlier harness (`script_sha` `fdfa178ce268`), which sent a
  re-attached probe in only one run (`100935`, delivered, management on gateway-2 per HAProxy's session log
  [inferred from its closed-session log and open-session count], victim gateway-3). The two gateway-2-victim runs
  among them (`094619`, `101850`) had no re-attached probe, so they say nothing here. Archived, not tabulated.
- **Six runs on 2026-12-16 are void:** every probe returned HTTP 401, because the REST login cookie had lapsed
  (about 8 h) and `scenario` did not log in. They carry no information. Their run directories
  (`run-F2-dns-220837` to `-225242`) are not archived; their driver log is.
- **Six runs on 2026-12-18 morning are INVALID:** the enrollment token had expired (`variant=expired`), the settle
  step's agent restarts were rejected and exited 0, and the fleet was empty (`run-F2-dns-120105` to `-121745`; no
  `dispatch.csv`). The harness did not stop. Not archived; their driver log is.

## Harness change

`scripts/ha/ha-gateway-failover-spike.sh` (a change to the rig script only, no product code):

1. `rest_login`, called by `scenario`, refreshes the admin session cookie (stale cookie = every probe a 401).
2. `dispatch_probe` marks the run `INVALID` if a probe does not return HTTP 200.
3. The agents on the victim at fault time are written to `victim_agents.txt`, and at +120 s up to two that have
   re-attached are probed (`+120s re-attached`); if none have, the run notes it and sends nothing.
4. `meta.txt` records `mgmt_holder=`, read from HAProxy's `gw_mgmt` session counts, and the run log says whether
   it is the victim.

**Not changed, and a known weakness:** the settle step still discards agent restart errors and carries on after
"only 0/100 registered", and nothing checks the enrollment token's age. Both produced the INVALID batch above.

## What this does and does not show

- **It shows, on this rig, that a command to an agent that re-attached away from a partitioned gateway was not
  delivered in 5 of 5 runs where that gateway held the server's management connection, and was delivered in 7 of
  7 where it did not.** That separates the two conditions completely at this sample size and gives finding 10 a
  trigger. It **does not** say 13.0's two lost probes had the same cause: 13.0's management placement was not
  recorded.
- **It does not show a mechanism**, and the probes' fate beyond the 6 s read.
- **Small numbers.** 12 runs, 5 and 7 per condition, two probes each, the same lowest-id agents chosen by sort,
  the two probes of a run sharing a gateway and a fault. Conditions were not randomised or interleaved, the
  management node was a consequence of rig history in batch c and set by hand in batch d, the harness script
  differs between batches (`f7b7dd9211d7`, then `961168c2af59`), and two early runs had host load of 9 to 13.
- **One host, 100 agents** (13.0 used 300), **a single replica.** Nothing here is evidence for the two-replica
  question (#7082). It does not say what a second server replica, or a different front for the management
  address, would do.
- **Operator reading, as an observation only:** nothing in the rig distinguishes "the node holding my management
  connection is partitioned from its agents" from a healthy gateway before a command is lost; the server's forward
  counter is not known to have moved (`yuzu_server_gateway_forward_total` was **not** read; the rig has no
  Prometheus).
- **Not done here:** the early-harness reruns on the corrected clock (item 5), H9, and any test of the proposed
  mechanism. They remain open on #7051.

## State left

The rig is up with the management connection on gateway-3 and the shuffled zone. These are point-in-time
statements. Run directories are under `~/.local/share/yuzu/ws13-spike/current/` (never the repository): batch c
`run-F2-dns-122942`, `-123906`, `-124736`, `-125630`, `-130526`, `-131403`; batch d `run-F2-dns-155830`, `-160736`,
`-161628`, `-162539`, `-163434`, `-164331`. A same-machine copy with checksums, **unscrubbed and not off-host**, is
described in `ws13-0-run-data-archive.md`.
