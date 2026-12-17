# #7051: the dropped-upstream fault (F3) with inventory, DEX, Spark enabled and registration churn

Measurement record. **No product code changed. The HA safe-to-scale gate is NOT lifted, and a second server
replica is NOT a supported deployment.** This advances #7051 (its second item); it does not close it. The rig
is the single-replica WS-13 13.0 failover spike, one host, **one run**, and a result here is evidence for this
rig only. It is **not evidence for or against any production configuration**, not evidence for the
two-replica question (#7082), and **its figures cannot be re-derived from this repository**: the raw run data
is on one machine and is not archived (see "Raw data").

Statements are tagged **[measured]** (read from a run directory that is not in this repository), **[code]**
(read from the repository, not run) or **[inferred]** (reasoned from the two, not tested). Untagged sentences
are method or caveats.

## The question

#7051's second item asks for the dropped-upstream fault to be re-run with inventory, DEX and Spark enabled and
some registration churn, recording the victim's circuit-breaker transitions and `/readyz`, with dispatch
probes at +120 s and +300 s to agents still attached to the victim. The 13.0 record
(`ws13-0-gateway-failover.md`) ran F3 with those three features disabled and no churn.

## Setting

- **Rig [measured].** `scripts/ha/ha-gateway-failover-spike.sh up --agents 100 --mgmt vip --dns-order fixed`:
  server, Postgres, three clustered gateways, an HAProxy L4 VIP, CoreDNS and 100 real agents over TLS, on one
  host. Recorded `script_sha` `fdfa178ce268`; image tag `s6-57f31114f8` for server, gateway and agent.
- **Fault [measured].** `F3`: on the node holding the most agents (the victim, gateway-3, 33 agents), DROP the
  node's path to the server (`iptables -I OUTPUT -p tcp -d 10.77.12.4 --dport 50055 -j DROP`
  [code, `ha-gateway-failover-spike.sh`]). The agent edge and the management plane stay intact. Window 400 s,
  then the fault is undone and recovery is timed.
- **Features on [measured].** The rig's compose file starts every agent with `--dex-disable`
  `--inventory-disable` `--spark-disable`. For this run the agents were recreated from a scratchpad override
  that is identical except those three flags are absent, so **the features-on condition is "those three flags
  removed" and nothing else** (the override is not in the repository; its hash is below). One agent's log showed the DEX observer armed, the Spark engine started with **0 sparks armed** (no
  system bus on this container host, so **Spark was started, not exercised**), and installed-software
  inventory messages on the server. This run does not measure what the features added to the upstream load.
- **Churn [measured].** A loop outside the script restarted 3 random agents every 20 s (102 individual agent
  restarts, 34 loop passes), from the start of the wrapper through the settle step, the 400 s window and
  recovery, so it ran throughout the fault.
- **Wrapper [measured].** One script (`run4.sh`, not in the repository) did: log in to the server's REST API;
  start the sampler loop; start the churn loop; run `scenario F3 --mode vip --window 400`; stop both loops.
- **Sampler [measured].** A loop outside the script, about once per 1.3 s (not once per second): each
  gateway's `/readyz` body (breaker state and per-endpoint state) and its breaker and upstream metrics, written
  to `breaker-sampler.csv`. The script's own `gw.csv` gave `/readyz` status codes (304 samples in the window).
  A `/readyz` body is captured only while it answers 200; a non-200 is recorded as such.
- **Host load [measured].** The run started at load average 1.3, 1.2, 0.9.

## Result: the victim and the healthy nodes

**One run: the victim's breaker opened and its `/readyz` went non-200, and the healthy gateways did not
change [measured].** This is one fault on one victim in one run. It does not touch the #7082 or slice 13.6
questions, and **the F2 and F3 records must not be used to rank health-check designs.**

| | Victim (gateway-3) | Healthy (gateway-1, gateway-2) |
|---|---|---|
| `/readyz` non-200 in the window | 281 of 304 samples; first at about 13 s (the breaker sampler first saw `open` at +14 s; the two samplers run on separate cycles, so a 1 s gap is timing, not a difference) | 0 samples |
| Breaker | open at +14 s; 14 `open` and 13 `half_open` transitions in the window (a 14th `half_open` at +423 s, after the fault was undone) | closed throughout |
| Agents held (churn-confounded) | 33 at the fault, 0 from about +24 s | rose to 50 each |
| Refusals or "busy" in any agent log | none | none |

- The breaker cycled: open, then half-open about 10 s to 30 s later, then open again within 2 to 5 s, repeating
  about every 30 s until the fault was undone at about +400 s. One more half-open followed at +423 s, after the
  undo, and no close was observed in the samples [measured]. The code's defaults are a failure threshold of 5
  and a reset timeout of 10 s that backs off to a 30 s maximum (`yuzu_gw_upstream.erl:532-544`, `gateway/config/sys.config:32-34` [code]),
  which agrees with the observed 10 s, 20 s and then 30 s spacing [inferred].
- `/readyz` answers 200 while the breaker is half-open and 503 while it is open, for the rig's single upstream
  endpoint (`yuzu_gw_health.erl:268-282` [code]). The 23 samples where `/readyz` answered 200 fell during
  half-open states [inferred: the sampler runs about every 1.3 s and the transitions are counters, so the
  match is by timestamp].
- The victim's `closed` transition counter was 0 at the sampler's last sample (about 25 s after the fault was
  undone) and 1 at a direct scrape afterwards. **When the breaker closed after the fault was undone was not
  captured.** The script's recovery line reads victim `/readyz` 200 after 1 s and all 100 agents routable
  after 1 s [measured]. **Do not quote this as a recovery time:** `/readyz` also answers 200 while the
  breaker is half-open, and the route-table check can read live before the breaker has closed.
- Upstream error counters on the victim at the end (cumulative, the gateway having started shortly before):
  `batch_heartbeat` timeout 195, `notify_stream` timeout 12, `inventory` timeout 7, `guardian` timeout 2,
  `register` timeout 1 [measured]. Inventory calls were attempted and timed out. The register error count is
  small compared with the heartbeat count.
- Reading the VIP: HAProxy marks a gateway down on a failing `/readyz` check and shuts its sessions
  (`fall 3`, `inter 3s`, `on-marked-down shutdown-sessions` [code, `haproxy.cfg`]). The victim's agent count
  reached 0 about 12 s after its first non-200 `/readyz`. Three failed checks at 3 s intervals is about 9 s
  plus check timing, and a 2 s difference is not distinguishable here, so this is consistent with the rule
  but does not confirm it [inferred; HAProxy's own state was not sampled in this run].

**Unlike F2 (`ws13-0-f2-long-window-100-agents.md`), here the VIP's check could see the fault, because with
the rig's single upstream endpoint the gateway reports not-ready while its breaker is open
(`yuzu_gw_health.erl:268-282` [code]; that the shed sessions followed from it is [inferred]).** With several
upstream endpoints the gateway is ready while any one is usable, which this rig does not exercise. The two
records are not a comparison of two health-check designs: the faults differ as well as the checks.

## What the script's counts do and do not say

The script reports 38 agents lost the connection (median 29.7 s) and 61 re-registered (median 40.9 s, worst
415.6 s), 39 agents that never re-registered in the window (`agents_that_never_reregistered_in_window`, which
is larger than the victim's 33 agents), 31 agents changing node and a peak of 7 registrations per second.
**Do not read any of these as the fault's effect, and do not read the 415.6 s as a recovery time.** The churn loop restarted agents throughout, and the script counts every connection loss and
registration in the window. The counts are kept here only so a reader of `summary.json` is not surprised by
them.

## Dispatch probes (single replica)

Probes are one `os_info` command to one agent per side, chosen from the route table at probe time. The
"victim-attached" agent is the first route row naming the victim with a session id. **The issue asks for
probes to agents still attached to the victim. That condition was not met at +120 s and +300 s: both probes
went to one agent (n=1) whose route lease had lapsed.**

| Probe | Result |
|---|---|
| +10 s, victim-attached (agent f348916d) | delivered |
| +10 s, other node | delivered |
| +120 s, victim-attached (agent 452c3939, lapsed lease) | not delivered, response status 2 (failure), no error text |
| +120 s, other node | delivered |
| +300 s, victim-attached (same agent 452c3939, lapsed lease; n=1) | not delivered, status 2 (failure), no error text |
| +300 s, other node | delivered |

[measured.] The +120 s and +300 s victim-attached probes went to the **same agent**. Its route row kept the
same session id and the victim's node name, and its lease flag was 0 from about +86 s to the last sample in
the window [measured, from the route samples]. So the probe at +120 s and +300 s was to an agent whose route
row had lapsed on the victim; the route samples do not show whether the agent re-registered. How many of the
victim's 33 agents moved is not known (the script's count of 31 is confounded by the churn). Why this agent's
row lapsed, and whether it was connected at all, was not traced. **This shows undispatchability for one
agent with a lapsed route lease, not for the fleet and not for an agent that is connected through a victim
whose breaker is open.** It is one agent on one single-replica rig, it is not an answer to #7082's
two-replica question, and it does not decide whether slice 13.6 enters the gate, which is not this record's to
decide. At +10 s a different victim-attached agent (f348916d) was delivered; that is consistent with the agent
edge being intact, and it is not the agent probed later.

## What this does not show

- One run, one victim, one host, one image set. **The timings are not production figures and are not a decided
  gate criterion.**
- The effect of the three features on the upstream load, the breaker or the registration rate: they were on,
  not compared against off. Spark was started with nothing armed.
- A fault-only count of lost or re-registered agents (the churn confounds the script's).
- When the breaker closed after the fault was undone, and whether the breaker's timers are the values the
  run used (the code defaults above are cited; the rig's configuration was not read back from the running
  gateway).
- The two-replica run (#7082), the lost-command repeat (the H7 control was done once since, `ws13-0-h7-control.md`), the early-harness runs on the corrected
  clock, and the off-host archive of the CSV inputs: all **not** covered here and still open on #7051. The refusal
  positive control was done once since (`ws13-0-refusal-positive-control.md`; one run, not a capacity result).

## Raw data

The run directory (`run-F3-vip-170729`, fault injected 2026-12-15T17:07:53, the run started about 16 s
earlier), the sampler file, the churn log, the compose override and the wrapper script that launched the run
are on the machine that ran the rig, are not in this repository, and have no stated retention. Provenance: the
rig script and `haproxy.cfg` were run from repository commit `d164a588b7` on branch
`test/7051-ws13-0-remeasure`, whose script blob (`git hash-object`) is the recorded `fdfa178ce268`;
`haproxy.cfg` was not hash-checked, so it is covered by that commit only by assumption. SHA-256 prefixes:

| File | Prefix |
|---|---|
| `summary.json` | `268204a534601de5` |
| `recovery.txt` | `a4a0d437bc059711` |
| `breaker-sampler.csv` | `ef834fa161d3d93e` |
| `churn.log` | `f1561636eb0c728e` |
| `agents-features.yml` (override) | `427dd24a662ac3c3` |
| `run4.sh` (wrapper) | `8502c29a4cb8cad3` |

A 16-character prefix detects an accidental swap and is not a tamper-evident chain. **No off-host copy of the
CSV inputs is kept or promised by this record**, so the figures above cannot be re-derived from the repository
alone. A same-machine archive with a per-file manifest was made on 2026-12-16 (`ws13-0-run-data-archive.md`); there is still no off-host copy, and #7051's archive item stays open.
