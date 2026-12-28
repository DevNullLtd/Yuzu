# #7051: a repeat of 13.0 finding 10, read against where the management connection sat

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
surviving gateway reach it, and does the answer differ with which gateway holds the server's management
connection?** The placement is an observed covariate, not a manipulated variable (see "What this does and does
not show").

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
  management on gateway-2 for all six **[inferred: not in these runs' `meta.txt`; read from HAProxy's stats after
  the batch (one open `gw_mgmt` session on gateway-2, and the closed sessions in its log accounting for the other
  four), no session having closed since 2026-12-17 09:22]**. Batch d (six runs, victims gateway-2, 3, 2, 3, 2, 3):
  `mgmt_holder=gw3` in all six `meta.txt` files, read once at fault time. To move the connection before batch d,
  gateway-2 was stopped (`docker stop`), one harmless `os_info` probe sent so the lazy management connection
  formed (HAProxy then showed it on gateway-3), and gateway-2 started again (`docker start`); on reconnect the
  connection goes to whichever backend `leastconn` picks, which is not controllable.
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
The "Management on" column is `meta.txt` for batch d and an inference from HAProxy's stats for batch c (see "Run order").

| Management node vs victim | Runs | Re-attached probes delivered |
|---|---|---|
| management **off** the victim | 7 | **14 of 14** |
| management **on** the victim | 5 | **0 of 10** |

- **[measured]** All 12 runs are valid: every probe returned HTTP 200 (read from `dispatch.csv`; the `INVALID`
  guard exists only in the batch d script, so batch c's validity rests on the recorded HTTP codes and the 100-agent
  settle), and every run settled with 100 agents. 24 of 24 other-node probes were delivered, including all 10 in
  management-on-victim runs. The victim held 27 to 44 agents at fault time (`victim_agents.txt`).
- **[measured; batch c placement inferred]** Across the batch change the pattern follows the management node: gateway-2 as victim failed with
  management on gateway-2 and delivered with management on gateway-3; gateway-3 as victim delivered with management
  on gateway-2 and failed with management on gateway-3. Gateway-1 was the victim only with management elsewhere.
  See the confounds below: this is across batches, not within one.
- **[measured]** The ten undelivered re-attached probes got HTTP 200 from `POST /api/command` and had no
  response recorded at the 6 s read. **Three** have a server log line "completed: status=2, exit_code=-1" (a
  failure completion: `os_info-0e7a23a64973b0b0` in `124736`, `os_info-267399862ec2365d` and
  `os_info-c6d2ddfe7fbef6c9` in `164331`); **seven have no line in the server or gateway logs** of the run
  directory (the other `124736` probe, both of `131403`, both of `160736`, both of `162539`). Command ids are
  not logged at the level the rig runs at, so **which hop dropped them is not established**, and whether any later
  completed after the read is not established (the harness reads once). So this record says "not delivered at the
  read", not "silently lost"; a status-2 completion is a reported failure, not a silent one.
- **[measured]** In all three of those logged failures the completion is written within 1 to 2 ms of a server log
  line "Agent <id> stream DISCONNECTED at gateway node `<victim>`" for the **same agent** (in `124736` the victim
  is `10.77.12.12`; in `164331` it is `10.77.12.13`, both times), even though that agent had registered and shown
  CONNECTED at another gateway about 2 minutes earlier (server log lines: `124736` 12:50:37.787 / .789; `164331`
  16:46:35.375 / .376 and 16:46:41.414 / .416). **[inferred, 3 of the 10 failing probes only]** That fits the
  command having been sent down the agent's old stream on the partitioned node and failing when that stale stream
  closed. The other seven have no such line, so this says nothing about them. The failure completions were logged 20 to 32 s **after** the
  harness's read (and 26 to 38 s after the send), so the harness's own 6 s read does not explain them; what set that
  moment (the stale stream's close, or a timer that expired then) is not established and is untested.
- **[measured]** The +10 s victim-attached probe was undelivered at the read in all 12 runs (the server log shows
  a status-2 completion for it in `130526` and `161628`, and none in the other ten). It is sent before agents
  have noticed the partition, so it is expected to fail and says nothing about finding 10.
- **[measured]** The other-node probes were delivered in every run, including the management-on-victim runs.
  **[inferred]** That is expected if they went to agents that had never been on the victim, since the other-node
  probe goes to the first agent routed elsewhere and need not have been on the victim.
- **[inferred, untested, supported by 3 of the 10 failing probes at most]** A reading consistent with the data: the
  management node holds stale local state for the agents that were attached to it, and a command routed through it
  reaches the old stream instead of following the agent's new route. No gateway-side logging was added to test
  this, and nothing here excludes other explanations.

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

The committed script differs from the one batch d ran (`961168c2af59`) by one run-log note string (a doubled `gw`
prefix in the "not the victim" note, fixed during review); no logic differs.

**Not changed, and known weaknesses of the harness.** The settle step still discards agent restart errors and
carries on after "only 0/100 registered", and nothing checks the enrollment token's age; both produced the INVALID
batch above. `INVALID` is a marker only: the run still finishes and a driver loop goes on to the next run, and a
later writer overwrites an earlier reason. `rest_login` aborts the whole script instead. An empty
`victim_agents.txt` (a failed query, a victim holding no agents, or none re-attached) all read as "no re-attached
probe sent" and none of them marks the run. `mgmt_holder` is read **once**, before the fault (nothing shows the connection did not move mid-run, and batch c recorded
none at all), and a failed read or
a two-valued answer only logs a note; the case match is a substring of the gateway's digit, not an exact name. In
this data the victim held 27 to 44 agents in every run and `mgmt_holder` was a single name in batch d, but the
harness does not enforce either. The batch c script (`f7b7dd9211d7`) and the 2026-12-17 script are not in git:
they exist only in the same-machine archive (a changed copy of the committed script, not a reproducible commit).

## What this does and does not show

- **It shows, on this rig, that a command to an agent that re-attached away from a partitioned gateway was not
  delivered at the read in 5 of 5 runs where that gateway held the server's management connection, and was
  delivered in 7 of 7 where it did not [measured; for batch c's 2 on-victim and 4 off-victim runs the placement is
  inferred, so 2 of the 5 and 4 of the 7 rest on that inference].** That separates the two conditions completely at this sample size, and it
  is an observed correlate of finding 10, not a demonstrated cause (treatment, batch and time are confounded: see
  below). It does **not** say 13.0's two lost probes had the same cause: 13.0's management placement was not
  recorded.
- **It does not show the mechanism**, and not the probes' fate beyond the 6 s read.
- **Confounds, stated.** (1) Management placement never changed *within* a batch: batch c is all gateway-2, batch d
  all gateway-3. Within a batch the condition varies only with the victim, so inside a batch "management on the
  victim" and "this gateway is the victim" are the same thing. Gateway-2 and gateway-3 each appear in both
  conditions, but only across the two batches, and gateway-1 was never a victim with management on it. So "not a
  gateway" is not established; "follows the management node across the batch change" is what the data show.
  (2) The batches differ in script (`f7b7dd9211d7`, then `961168c2af59`), in clock time, and in host load (9 to 13 in
  two early batch c runs). (3) Before batch d only, gateway-2 was stopped and started (to move the management
  connection), so its uptime and local state differed from batch c's gateway-2. (4) The management node was a
  consequence of rig history in batch c and set by hand in batch d; no order was randomised or interleaved.
- **Small numbers, not independent.** 12 runs, 7 and 5 per condition, two probes each; the probes of one run share
  a fault and a gateway, so the independent trials are 7 and 5, not 14 and 10. The agents probed are the lowest
  ids in sort order and the same ids can recur across runs; the victim held 27 to 44 agents, not examined as a
  covariate.
- **What "re-attached" and "accepted" prove.** "Re-attached" is a route-table fact (a row naming another node with
  a session id) at probe time. For each of the ten failing probes the server log also shows that agent's stream
  CONNECTED at a gateway other than the victim before the probe (all ten by a server log line).
  "Accepted" is only an HTTP 200 from `POST /api/command`; the harness does not record the response body, the
  sent or reached counts, and a failed command-id parse would read as a lost command. For seven of the ten that
  the command left the server is not shown.
- **One host, 100 agents** (13.0 used 300), **a single replica.** Nothing here is evidence for the two-replica
  question (#7082). It does not say what a second server replica, or a different front for the management
  address, would do.
- **Operator reading, as an observation only:** nothing in the rig distinguishes "the node holding my management
  connection is partitioned from its agents" from a healthy gateway before a command is lost; the server's forward
  counter was **not** read (the rig has no Prometheus). Whether `YuzuGatewayForwardUnavailable` would fire is
  untested, and a forward the management gateway accepted and then dropped would probably not count as
  `unavailable`.
- **Not done here:** the early-harness reruns on the corrected clock (item 5), H9, an interleaved or
  randomised design (management moved within a batch, management on gateway-1), a second look at the probes after
  the 6 s read, and any test of the mechanism. They remain open on #7051, except that H9 and an interleaved
  design (with management on gateway-3 throughout) have since been run in `ws13-0-f3-probes-f10-interleave-h9.md`.

## State left

The rig is up with the management connection on gateway-3 and the shuffled zone. These are point-in-time
statements. Run directories are under `~/.local/share/yuzu/ws13-spike/current/` (never the repository): batch c
`run-F2-dns-122942`, `-123906`, `-124736`, `-125630`, `-130526`, `-131403`; batch d `run-F2-dns-155830`, `-160736`,
`-161628`, `-162539`, `-163434`, `-164331`. A same-machine copy with checksums, **unscrubbed and not off-host**, is
described in `ws13-0-run-data-archive.md`.
